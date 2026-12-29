"""Desired-vs-live diff for ``spiffe-binding.v1`` (offline; no tenant readback)."""

from __future__ import annotations

from typing import Any

from keeper_manifest.core._diff_kernel import (
    CollectionDiffSpec,
    FamilyDiffSpec,
    make_family_diff,
)
from keeper_manifest.core.domains.spiffe.models_spiffe import SpiffeBindingManifestV1


def _spiffe_match_keys(rule: Any) -> tuple[str, ...]:
    spiffe_id = str(getattr(rule, "spiffe_id", "") or "")
    return (spiffe_id,) if spiffe_id else ()


def _spiffe_rule_payload(rule: Any, manifest: SpiffeBindingManifestV1) -> dict[str, Any]:
    payload = rule.model_dump(mode="python", exclude_none=True)
    payload["manifest_trust_domain"] = manifest.trust_domain
    payload["allowed_audiences"] = list(manifest.allowed_audiences)
    return payload


_SPEC = FamilyDiffSpec(
    live_keys=("rules",),
    live_unsupported_error=(
        "spiffe-binding.v1 live readback requires a Keeper SPIFFE/SVID policy "
        "enforcement API - pass live=None"
    ),
    default_manifest_name="spiffe-binding",
    collections=(
        CollectionDiffSpec(
            attr="rules",
            resource_type="spiffe_rule",
            payload_fn=_spiffe_rule_payload,
            match_keys_fn=_spiffe_match_keys,
        ),
    ),
)

compute_spiffe_diff = make_family_diff(
    _SPEC,
    SpiffeBindingManifestV1,
    name="compute_spiffe_diff",
    doc="Emit diff rows for every declared SPIFFE identity rule.",
    module=__name__,
)

__all__ = ["compute_spiffe_diff"]
