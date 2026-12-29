"""Desired-vs-live diff for ``ai-act-profile.v1`` (offline; no tenant readback)."""

from __future__ import annotations

from typing import Any

from keeper_manifest.core._diff_kernel import (
    CollectionDiffSpec,
    FamilyDiffSpec,
    make_family_diff,
)
from keeper_manifest.core.domains.ai.models_ai_act import AiActProfileManifestV1


def _ai_act_uid_ref(item: Any, name: str, idx: int) -> str:
    return str(getattr(item, "uid_ref", None) or f"{name}.{idx}")


def _ai_act_title(item: Any, _name: str, _idx: int, uid_ref: str) -> str:
    article = getattr(item, "article", None)
    return str(article) if article else uid_ref


_SPEC = FamilyDiffSpec(
    live_keys=("logging_requirements", "oversight_gates", "controls"),
    live_unsupported_error=(
        "ai-act-profile.v1 live readback requires a Keeper AI Act "
        "compliance-profile writer/readback API - pass live=None"
    ),
    default_manifest_name="ai-act-profile.v1",
    collections=(
        CollectionDiffSpec(
            attr="logging_requirements",
            resource_type="ai_act_logging_req",
            uid_ref_fn=_ai_act_uid_ref,
            title_fn=_ai_act_title,
        ),
        CollectionDiffSpec(
            attr="oversight_gates",
            resource_type="ai_act_oversight_gate",
            uid_ref_fn=_ai_act_uid_ref,
            title_fn=_ai_act_title,
        ),
        CollectionDiffSpec(
            attr="controls",
            resource_type="ai_act_control",
            uid_ref_fn=_ai_act_uid_ref,
            title_fn=_ai_act_title,
        ),
    ),
)

compute_ai_act_diff = make_family_diff(
    _SPEC,
    AiActProfileManifestV1,
    name="compute_ai_act_diff",
    doc="Emit diff rows for every declared AI Act profile resource.",
    module=__name__,
)

__all__ = ["compute_ai_act_diff"]
