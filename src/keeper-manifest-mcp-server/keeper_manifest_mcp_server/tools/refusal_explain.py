"""Explain policy refusals from manifests."""

from __future__ import annotations

from typing import Any

from keeper_manifest.core.errors import ManifestError
from keeper_manifest.core.manifest_loader import read_manifest_document_string
from keeper_manifest.core.redact import (
    extract_structured_secrets,
    scrub_diagnostic_context,
)
from keeper_manifest.core.refusal import DEFAULT_PREDICATES, RefusalRunner
from keeper_manifest.core.resource_limits import ResourceLimitError
from keeper_manifest.governance.policy_check import policy_check as governance_policy_check

from keeper_manifest_mcp_server.paths import read_safe_manifest_text
from keeper_manifest_mcp_server.providers_gate import validate_mcp_string
from keeper_manifest_mcp_server.safety import tool_response


def refusal_explain(manifest_path: str) -> dict[str, Any]:
    """Explain why the refusal pack rejects a manifest."""
    return tool_response(lambda: {"refusals": _refusal_rows(manifest_path)})


def policy_check(manifest_path: str) -> dict[str, Any]:
    """Return aggregated refusal-pack and 4-state policy output for a manifest."""

    def _check() -> dict[str, Any]:
        checked_path = validate_mcp_string(manifest_path, field="manifest_path")
        assert checked_path is not None
        manifest = _load_manifest(checked_path)
        extra_secrets = extract_structured_secrets(manifest)

        refusals = _refusal_rows_from_manifest(manifest)
        fallback_rows = _fallback_validate(manifest)
        gov_out = governance_policy_check(manifest)

        violations = list(gov_out.get("violations") or [])
        for row in fallback_rows:
            violations.append(dict(row))

        decision = str(gov_out.get("decision") or ("refused" if refusals else "allowed"))
        status = str(gov_out.get("status") or ("refused" if refusals else "ok"))
        if fallback_rows and decision == "allowed":
            decision = "refused"
            status = "refused"

        payload: dict[str, Any] = {
            "status": status,
            "decision": decision,
            "pack": "baseline-2026",
            "refusals": refusals,
            "violations": violations,
            "external_policy": gov_out.get("external_policy"),
            "provenance": gov_out.get("provenance"),
            "mutation": False,
        }
        if gov_out.get("error"):
            payload["error"] = gov_out["error"]
        result: dict[str, Any] = scrub_diagnostic_context(payload, extra_secrets=extra_secrets)
        return result

    return tool_response(_check)


def _refusal_rows(manifest_path: str) -> list[dict[str, str]]:
    checked_path = validate_mcp_string(manifest_path, field="manifest_path")
    assert checked_path is not None
    manifest = _load_manifest(checked_path)
    extra_secrets = extract_structured_secrets(manifest)
    rows = _refusal_rows_from_manifest(manifest)
    scrubbed: list[dict[str, str]] = scrub_diagnostic_context(rows, extra_secrets=extra_secrets)
    return scrubbed


def _refusal_rows_from_manifest(manifest: dict[str, Any]) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for violation in RefusalRunner(DEFAULT_PREDICATES).check(manifest):
        rows.append(
            {
                "code": f"REFUSE.{violation.predicate.removeprefix('refuse_').upper()}",
                "predicate": violation.predicate,
                "severity": violation.severity,
                "reason": violation.reason,
                "remediation": violation.remediation,
                "uid_ref": violation.uid_ref,
                "path": violation.uid_ref,
            }
        )
    rows.extend(_fallback_validate(manifest))
    return rows


def _fallback_validate(manifest: dict[str, Any]) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    records = manifest.get("records", [])
    if isinstance(records, dict):
        records = list(records.values())
    if not isinstance(records, list):
        return rows
    for index, record in enumerate(item for item in records if isinstance(item, dict)):
        grants = record.get("grants") or {}
        principals: list[str] = []
        if isinstance(grants, dict):
            for field in ("users", "roles", "teams"):
                value = grants.get(field) or []
                principals.extend(value if isinstance(value, list) else [value])
        if len([item for item in principals if item]) > 3:
            rows.append(
                {
                    "code": "REFUSE.SHARED_CREDENTIAL",
                    "reason": "more than three principals granted",
                    "path": f"records[{index}]",
                }
            )
    return rows


def _load_manifest(manifest_path: str) -> dict[str, Any]:
    try:
        path, raw = read_safe_manifest_text(manifest_path)
    except ResourceLimitError as exc:
        raise ValueError(str(exc)) from exc
    if not raw.strip():
        return {}
    try:
        return read_manifest_document_string(raw, suffix=path.suffix)
    except (ManifestError, ResourceLimitError) as exc:
        raise ValueError(str(exc)) from exc
