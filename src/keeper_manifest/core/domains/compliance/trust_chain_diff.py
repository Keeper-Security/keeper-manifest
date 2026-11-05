"""Desired-vs-live diff for ``ai-agent-trust-chain.v1`` (offline; no tenant readback)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import (
    Change,
    classify_live_item_change,
    extract_live_collection,
)
from keeper_manifest.core.domains.compliance.models_trust_chain import TrustChainManifestV1


def compute_trust_chain_diff(
    manifest: TrustChainManifestV1,
    live: Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,  # noqa: ARG004 - reserved when live snapshots exist
) -> list[Change]:
    """Emit diff rows for every declared AI agent trust-chain rule."""
    live_index = extract_live_collection(
        live,
        ("rules",),
        "ai-agent-trust-chain.v1 live readback requires Keeper trust-chain/delegation "
        "lifecycle APIs - pass live=None",
    )

    name = manifest_name or "ai-agent-trust-chain"
    changes: list[Change] = []

    for idx, rule in enumerate(manifest.rules):
        payload = rule.model_dump(mode="python", exclude_none=True)
        uid_ref = str(getattr(rule, "uid_ref", None) or f"{name}.rules.{idx}")
        title = str(getattr(rule, "name", None) or uid_ref)
        changes.append(
            classify_live_item_change(
                uid_ref=uid_ref,
                resource_type="trust_chain_rule",
                title=title,
                payload=payload,
                manifest_name=name,
                live_index=live_index,
            ),
        )

    return changes


__all__ = ["compute_trust_chain_diff"]
