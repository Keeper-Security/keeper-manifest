"""Policy-check engine for the governance façade.

Wraps keeper_manifest.core.refusal's evaluation. When OPA/Cedar are
configured in the environment, also delegates to
keeper_manifest.policy.engine for extended policy bridge checks.

Read+propose only - no mutations here.
"""

from __future__ import annotations

import logging
from typing import Any

log = logging.getLogger(__name__)


def policy_check(manifest_data: dict[str, Any]) -> dict[str, Any]:
    """Evaluate refusal-pack policies against a manifest.

    Runs the offline refusal-predicate suite and, if OPA/Cedar are
    reachable, the policy-engine bridge checks.  Returns a structured
    result suitable for the MCP tool layer and CLI output.

    Args:
        manifest_data: The loaded manifest dict (post-schema-validation).

    Returns:
        dict with keys:
            - status: 'ok' | 'refused' | 'error'
            - violations: list of violation dicts (from refusal predicates)
            - opa_result: result from OPA bridge (if available, else None)
            - cedar_result: result from Cedar bridge (if available, else None)
            - mutation: False (read-only)
    """
    from keeper_manifest.governance.refusal import evaluate_refusal_pack

    try:
        refusal_result = evaluate_refusal_pack(manifest_data)
    except Exception as exc:  # noqa: BLE001 - intentional broad catch: refusal pack evaluation boundary
        return {
            "status": "error",
            "error": str(exc),
            "violations": [],
            "opa_result": None,
            "cedar_result": None,
            "mutation": False,
        }

    opa_result = None
    cedar_result = None

    try:
        from keeper_manifest.policy.engine import validate_policy

        policy_out = validate_policy(manifest_data, policy_path="")
        if hasattr(policy_out, "allowed"):
            opa_result = {"allowed": policy_out.allowed}
        elif isinstance(policy_out, dict):
            opa_result = policy_out
    except Exception as exc:  # noqa: BLE001 - intentional broad catch: optional policy engine fallback
        log.debug("policy engine unavailable: %s", exc)

    status = refusal_result.get("status", "ok")

    return {
        "status": status,
        "violations": refusal_result.get("violations", []),
        "count": refusal_result.get("count", 0),
        "opa_result": opa_result,
        "cedar_result": cedar_result,
        "mutation": False,
    }
