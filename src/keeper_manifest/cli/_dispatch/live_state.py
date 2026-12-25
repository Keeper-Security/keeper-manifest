"""Explicit discovery routing for the capability manifest families."""

from __future__ import annotations

import inspect
from collections.abc import Sized
from typing import Any

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ObservedSnapshot

# Schema collection/method identifiers, independent of credential values.
_AI_DISCOVERY_METHOD = "discover_ai_token_configuration"
_SCANNER_DISCOVERY_METHOD = "discover_secret_scanner"

# Family slot -> discovery method. These are separate from the legacy loaders.
FAMILY_DISCOVERY = {
    "nhi": "discover_nhi",
    "ai_agent": "discover_ai_agent",
    "agentic_skill_policy": "discover_agentic_skill_policy",
    "agent_memory_policy": "discover_agent_memory_policy",
    "mcp_allowlist": "discover_mcp_allowlist",
    "ai_act": "discover_ai_act",
    "ai_policy": "discover_ai_policy_configuration",
    "ai_token": _AI_DISCOVERY_METHOD,
    "cmmc": "discover_cmmc",
    "dora": "discover_dora",
    "pqc": "discover_pqc",
    "itsm_gate": "discover_itsm_gate",
    "slack_gate": "discover_slack_gate",
    "mcp_binding": "discover_mcp_binding",
    "spiffe": "discover_spiffe",
    "trust_chain": "discover_trust_chain",
    "db_access": "discover_db_access",
    "pipeline_env": "discover_pipeline_env",
    "cloud_jit": "discover_cloud_jit",
    "compliance_m": "discover_compliance_m",
    "cspm": "discover_cspm",
    "evidence_stream": "discover_evidence_stream",
    "secret_scanner": _SCANNER_DISCOVERY_METHOD,
    "device_approval": "discover_device_approval",
    "automator": "discover_automators",
    "agent_kit_m": "discover_agent_kit_m",
    "jit": "discover_jit_access",
}


def discover_family_states(
    provider: Any, slots: Any, *, provider_name: str, manifest_name: str
) -> dict[str, Any]:
    """Invoke the actual discovery hook; missing remote readback is never empty state."""
    snapshots: dict[str, Any] = {}
    for attr, method_name in FAMILY_DISCOVERY.items():
        manifest = getattr(slots, attr, None)
        if manifest is None:
            continue
        if provider_name == "mock" and hasattr(provider, "family_state_snapshot"):
            snapshots[attr] = provider.family_state_snapshot(manifest, manifest_name=manifest_name)
            continue
        if attr in {
            "agent_memory_policy",
            "trust_chain",
            "pqc",
            "agent_kit_m",
            "pipeline_env",
            "spiffe",
            "jit",
        }:
            family_label = "jit-access.v1" if attr == "jit" else attr
            raise CapabilityError(
                reason=f"{family_label} native lifecycle/readback is unsupported",
                next_action="use --provider mock for offline validation; use keeper-ksm.v1 for managed client lifecycle",
            )
        provider._policy_manifest_name = manifest_name
        discover = getattr(provider, method_name, None)
        if discover is None and attr == "ai_policy":
            discover = getattr(provider, "discover_ai_policy", None)
        elif discover is None and attr == "ai_token":
            discover = getattr(provider, "discover_ai_token", None)
        if discover is None:
            raise CapabilityError(
                reason=f"provider {provider_name!r} has no {attr} live readback",
                next_action="use a provider with actual family discovery, or --provider mock for offline simulation",
            )
        if attr == "automator":
            snapshot = discover()
        elif attr in {"ai_policy", "ai_token"}:
            try:
                sig = inspect.signature(discover)
                accepts_manifest = any(
                    p.kind
                    in (
                        inspect.Parameter.POSITIONAL_ONLY,
                        inspect.Parameter.POSITIONAL_OR_KEYWORD,
                        inspect.Parameter.VAR_POSITIONAL,
                    )
                    for p in sig.parameters.values()
                )
            except (TypeError, ValueError):
                accepts_manifest = True
            snapshot = discover(manifest) if accepts_manifest else discover()
        else:
            snapshot = discover(manifest)
        if isinstance(snapshot, ObservedSnapshot):
            if snapshot.status != "complete":
                raise CapabilityError(
                    reason=f"{attr} discovery returned {snapshot.status!r} snapshot ({snapshot.reason or 'unverified'})",
                    next_action="check provider readback support before planning mutations",
                )
            if (
                isinstance(snapshot.items, Sized)
                and len(snapshot.items) == 0
                and not snapshot.verified_empty
            ):
                raise CapabilityError(
                    reason=f"{attr} discovery returned unverified empty snapshot",
                    next_action="check provider readback support before planning mutations",
                )
            snapshot = snapshot.items
        if snapshot is None:
            raise CapabilityError(
                reason=f"{attr} discovery returned no verified snapshot",
                next_action="check provider readback support before planning mutations",
            )
        snapshots[attr] = snapshot
    return snapshots
