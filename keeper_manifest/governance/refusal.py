"""Re-exports from keeper_manifest.core.refusal.

Governance engine read path: evaluate refusal packs, surface violation codes.
Read+propose only — no mutations here.

Naming note: The substrate uses ``RefusalViolation``; this module also
exposes it as ``RefusalRow`` for API-surface compatibility with the
governance façade contract. Both names refer to the same class.
"""

from __future__ import annotations

from typing import Any

from keeper_manifest.core.refusal import (
    DEFAULT_PREDICATES,
    RefusalPredicate,
    RefusalRunner,
    RefusalViolation,
    Severity,
    refuse_missing_class,
    refuse_pre_compromised,
    refuse_shared_credential,
    refuse_unrotated_age,
    refuse_wildcard_scope,
)

# Stable alias exposed by the governance façade contract
RefusalRow = RefusalViolation

__all__ = [
    "DEFAULT_PREDICATES",
    "RefusalPredicate",
    "RefusalRow",
    "RefusalRunner",
    "RefusalViolation",
    "Severity",
    "evaluate_refusal_pack",
    "refuse_missing_class",
    "refuse_pre_compromised",
    "refuse_shared_credential",
    "refuse_unrotated_age",
    "refuse_wildcard_scope",
]


def evaluate_refusal_pack(
    manifest_data: dict[str, Any],
    predicates: list[RefusalPredicate] | None = None,
) -> dict[str, Any]:
    """Evaluate refusal-pack predicates against a manifest document.

    This is the primary entry point for offline policy checks.  It wraps
    ``RefusalRunner`` from the substrate and returns a structured result
    dict rather than a raw list, making it easy to consume in the
    governance façade and MCP tool layer.

    Args:
        manifest_data: The loaded manifest dict (post-schema-validation).
        predicates: Optional custom predicate list; defaults to
            ``DEFAULT_PREDICATES``.

    Returns:
        dict with keys:
            - status: 'ok' | 'refused'
            - violations: list of RefusalViolation dicts
            - count: number of violations
            - mutation: False (read-only, never mutates)
    """
    runner = RefusalRunner(predicates if predicates is not None else DEFAULT_PREDICATES)
    violations: list[RefusalViolation] = runner.check(manifest_data)
    return {
        "status": "refused" if violations else "ok",
        "violations": [
            {
                "uid_ref": v.uid_ref,
                "predicate": v.predicate,
                "severity": v.severity,
                "reason": v.reason,
                "remediation": v.remediation,
            }
            for v in violations
        ],
        "count": len(violations),
        "mutation": False,
    }
