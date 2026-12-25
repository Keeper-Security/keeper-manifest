"""Policy-check engine for the governance façade.

Wraps keeper_manifest.core.refusal's evaluation. When OPA/Cedar are
configured in the environment, also delegates to
keeper_manifest.policy.engine for extended policy bridge checks.

Read+propose only - no mutations here.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any

from keeper_manifest.core.redact import (
    extract_structured_secrets,
    scrub_diagnostic_context,
)
from keeper_manifest.policy import engine as policy_engine
from keeper_manifest.policy.engine import (
    PolicyDecision,
    PolicyResult,
    _compute_input_sha256,
    _scrub_text,
)

log = logging.getLogger(__name__)

_POLICY_PATH_ENV = "KEEPER_MANIFEST_POLICY_PATH"
_POLICY_ENGINE_ENV = "KEEPER_MANIFEST_POLICY_ENGINE"

_DECISION_PRECEDENCE: dict[PolicyDecision, int] = {
    "allowed": 0,
    "refused": 1,
    "unavailable": 2,
    "error": 3,
}

_STATUS_FOR_DECISION: dict[PolicyDecision, str] = {
    "allowed": "ok",
    "refused": "refused",
    "unavailable": "unavailable",
    "error": "error",
}


def _extract_secrets_safe(manifest_data: Any) -> set[str]:
    try:
        return extract_structured_secrets(manifest_data)
    except Exception:  # noqa: BLE001
        return set()


def _resolve_external_config(
    policy_path: str | Path | None,
    engine: str | None,
) -> tuple[bool, str, str]:
    if policy_path is not None:
        raw_path = str(policy_path).strip()
        configured = True
    else:
        raw_path = os.environ.get(_POLICY_PATH_ENV, "").strip()
        configured = bool(raw_path)

    if engine is not None and str(engine).strip():
        resolved_engine = str(engine).strip().lower()
    else:
        env_engine = os.environ.get(_POLICY_ENGINE_ENV, "").strip().lower()
        if env_engine:
            resolved_engine = env_engine
        elif raw_path.lower().endswith(".cedar"):
            resolved_engine = "cedar"
        else:
            resolved_engine = "opa"
    return configured, raw_path, resolved_engine


def _serialize_external_result(
    ext_res: PolicyResult,
    fallback_engine: str,
    extra_secrets: set[str],
) -> tuple[dict[str, Any], list[dict[str, Any]], str]:
    engine_raw = ext_res.engine
    engine_label = (
        engine_raw.value
        if isinstance(engine_raw, policy_engine.PolicyEngine)
        else (str(engine_raw).strip().lower() if engine_raw else fallback_engine)
    )
    ext_decision: PolicyDecision = ext_res.decision
    violation_dicts: list[dict[str, Any]] = []
    for item in ext_res.violations:
        msg = _scrub_text(str(item.message), extra_secrets)
        violation_dicts.append(
            {
                "uid_ref": _scrub_text(str(item.resource_uid_ref), extra_secrets),
                "rule": _scrub_text(str(item.rule), extra_secrets),
                "reason": msg,
                "message": msg,
                "severity": _scrub_text(str(item.severity), extra_secrets),
            }
        )
    scrubbed_error = (
        _scrub_text(str(ext_res.error), extra_secrets) if ext_res.error is not None else None
    )
    prov_clean = scrub_diagnostic_context(dict(ext_res.provenance), extra_secrets=extra_secrets)
    serialized: dict[str, Any] = {
        "decision": ext_decision,
        "evaluated": bool(ext_res.evaluated),
        "passed": bool(ext_res.passed),
        "engine": engine_label,
        "violations": violation_dicts,
        "error": scrubbed_error,
        "provenance": prov_clean,
    }
    return serialized, violation_dicts, engine_label


def policy_check(
    manifest_data: dict[str, Any],
    *,
    policy_path: str | Path | None = None,
    engine: str | None = None,
    entities_path: str | Path | None = None,
) -> dict[str, Any]:
    """Evaluate refusal-pack and optional external OPA/Cedar policies against a manifest.

    Runs the offline refusal-predicate suite and, only when an external policy is
    explicitly configured via ``policy_path`` or ``KEEPER_MANIFEST_POLICY_PATH``,
    invokes the external policy bridge and aggregates fail-closed:
    ``error > unavailable > refused > allowed``.
    """
    from keeper_manifest.governance import refusal as refusal_mod

    extra_secrets = _extract_secrets_safe(manifest_data)
    configured, resolved_path, resolved_engine = _resolve_external_config(policy_path, engine)
    input_sha = _compute_input_sha256(manifest_data)

    try:
        refusal_result = refusal_mod.evaluate_refusal_pack(manifest_data)
    except Exception as exc:  # noqa: BLE001 - intentional broad catch: refusal pack evaluation boundary
        scrubbed_exc = _scrub_text(str(exc), extra_secrets)
        return {
            "status": "error",
            "decision": "error",
            "evaluated": False,
            "error": scrubbed_exc,
            "violations": [],
            "count": 0,
            "opa_result": None,
            "cedar_result": None,
            "external_policy": {
                "configured": configured,
                "evaluated": False,
                "decision": "error" if configured else "unavailable",
            },
            "provenance": {
                "baseline_pack": "baseline-2026",
                "input_sha256": input_sha,
                "external": None,
            },
            "mutation": False,
        }

    raw_baseline_violations = refusal_result.get("violations", [])
    baseline_violations: list[dict[str, Any]] = scrub_diagnostic_context(
        list(raw_baseline_violations) if isinstance(raw_baseline_violations, list) else [],
        extra_secrets=extra_secrets,
    )
    local_refused = refusal_result.get("status") == "refused" or bool(baseline_violations)
    local_decision: PolicyDecision = "refused" if local_refused else "allowed"

    if not configured:
        return {
            "status": _STATUS_FOR_DECISION[local_decision],
            "decision": local_decision,
            "evaluated": True,
            "violations": baseline_violations,
            "count": len(baseline_violations),
            "opa_result": None,
            "cedar_result": None,
            "external_policy": {
                "configured": False,
                "evaluated": False,
                "decision": "unavailable",
            },
            "provenance": {
                "baseline_pack": "baseline-2026",
                "input_sha256": input_sha,
                "external": None,
            },
            "mutation": False,
        }

    try:
        if entities_path is not None:
            ext_out = policy_engine.validate_policy(
                manifest_data,
                resolved_path,
                engine=resolved_engine,
                entities_path=entities_path,
            )
        else:
            ext_out = policy_engine.validate_policy(
                manifest_data,
                resolved_path,
                engine=resolved_engine,
            )
    except Exception as exc:  # noqa: BLE001 - intentional broad catch: external engine boundary
        scrubbed_exc = _scrub_text(str(exc), extra_secrets)
        log.debug("policy engine failed: %s", scrubbed_exc)
        ext_out = PolicyResult(
            passed=False,
            evaluated=False,
            decision="error",
            engine=resolved_engine,
            error=scrubbed_exc,
            provenance={"engine": resolved_engine, "input_sha256": input_sha},
        )

    serialized_ext, ext_violations, engine_label = _serialize_external_result(
        ext_out, resolved_engine, extra_secrets
    )
    opa_result: dict[str, Any] | None = serialized_ext if engine_label == "opa" else None
    cedar_result: dict[str, Any] | None = serialized_ext if engine_label == "cedar" else None

    ext_decision: PolicyDecision = ext_out.decision
    final_decision: PolicyDecision = (
        ext_decision
        if _DECISION_PRECEDENCE[ext_decision] >= _DECISION_PRECEDENCE[local_decision]
        else local_decision
    )
    combined_violations = [*baseline_violations, *ext_violations]
    ext_prov = serialized_ext["provenance"]

    out: dict[str, Any] = {
        "status": _STATUS_FOR_DECISION[final_decision],
        "decision": final_decision,
        "evaluated": bool(ext_out.evaluated),
        "violations": combined_violations,
        "count": len(combined_violations),
        "opa_result": opa_result,
        "cedar_result": cedar_result,
        "external_policy": {
            "configured": True,
            "evaluated": bool(ext_out.evaluated),
            "decision": ext_decision,
            "engine": engine_label,
            "passed": bool(ext_out.passed),
            "violations": ext_violations,
            "error": serialized_ext["error"],
            "provenance": ext_prov,
        },
        "provenance": {
            "baseline_pack": "baseline-2026",
            "input_sha256": ext_prov.get("input_sha256") or input_sha,
            "policy_sha256": ext_prov.get("policy_sha256"),
            "engine": ext_prov.get("engine"),
            "engine_version": ext_prov.get("engine_version"),
            "external": ext_prov,
        },
        "mutation": False,
    }
    if serialized_ext["error"] is not None and final_decision in ("error", "unavailable"):
        out["error"] = serialized_ext["error"]
    return out
