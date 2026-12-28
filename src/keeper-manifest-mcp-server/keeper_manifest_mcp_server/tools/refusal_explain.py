"""Explain policy refusals from manifests."""

from __future__ import annotations

from typing import Any

from keeper_manifest.core.errors import ManifestError
from keeper_manifest.core.manifest_loader import read_manifest_document_string
from keeper_manifest.core.refusal import DEFAULT_PREDICATES, RefusalRunner
from keeper_manifest.core.resource_limits import ResourceLimitError
from keeper_manifest.governance.policy_check import policy_check as governance_policy_check

from keeper_manifest_mcp_server.paths import read_safe_manifest_text
from keeper_manifest_mcp_server.providers_gate import validate_mcp_string
from keeper_manifest_mcp_server.redact import (
    extract_manifest_secrets_checked,
    format_malformed_manifest_error,
    format_malformed_manifest_message,
    is_untrusted_parse_error,
    scrub_value_with_secrets,
)
from keeper_manifest_mcp_server.safety import tool_response


def refusal_explain(manifest_path: str) -> dict[str, Any]:
    """Explain why the refusal pack rejects a manifest."""
    return tool_response(lambda: {"refusals": _refusal_rows(manifest_path)})


def policy_check(manifest_path: str) -> dict[str, Any]:
    """Return aggregated refusal-pack and 4-state policy output for a manifest."""

    def _check() -> dict[str, Any]:
        checked_path = validate_mcp_string(manifest_path, field="manifest_path")
        assert checked_path is not None
        manifest, extra_secrets = _load_manifest_and_secrets(checked_path)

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

        raw_prov = gov_out.get("provenance")
        public_prov: Any = raw_prov
        if isinstance(raw_prov, dict):
            public_prov = dict(raw_prov)
            public_prov.pop("input_sha256", None)
            if isinstance(public_prov.get("external"), dict):
                ext_nested = dict(public_prov["external"])
                ext_nested.pop("input_sha256", None)
                public_prov["external"] = ext_nested

        raw_ext_policy = gov_out.get("external_policy")
        public_ext_policy: Any = raw_ext_policy
        if isinstance(raw_ext_policy, dict):
            public_ext_policy = dict(raw_ext_policy)
            if isinstance(public_ext_policy.get("provenance"), dict):
                ext_prov_copy = dict(public_ext_policy["provenance"])
                ext_prov_copy.pop("input_sha256", None)
                public_ext_policy["provenance"] = ext_prov_copy

        payload: dict[str, Any] = {
            "status": status,
            "decision": decision,
            "pack": "baseline-2026",
            "refusals": refusals,
            "violations": violations,
            "external_policy": public_ext_policy,
            "provenance": public_prov,
            "mutation": False,
        }
        if gov_out.get("error"):
            payload["error"] = gov_out["error"]
        result: dict[str, Any] = scrub_value_with_secrets(payload, extra_secrets)
        return result

    return tool_response(_check)


def _refusal_rows(manifest_path: str) -> list[dict[str, str]]:
    checked_path = validate_mcp_string(manifest_path, field="manifest_path")
    assert checked_path is not None
    manifest, extra_secrets = _load_manifest_and_secrets(checked_path)
    rows = _refusal_rows_from_manifest(manifest)
    scrubbed: list[dict[str, str]] = scrub_value_with_secrets(rows, extra_secrets)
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


def _load_manifest_and_secrets(manifest_path: str) -> tuple[dict[str, Any], tuple[str, ...]]:
    try:
        path, raw = read_safe_manifest_text(manifest_path)
    except ResourceLimitError as exc:
        raise ValueError(str(exc)) from exc
    if not raw.strip():
        return {}, ()
    try:
        manifest = read_manifest_document_string(raw, suffix=path.suffix)
    except (ManifestError, ResourceLimitError) as exc:
        if is_untrusted_parse_error(exc):
            raise ValueError(format_malformed_manifest_error(exc)) from exc
        raise ValueError(str(exc)) from exc
    extraction = extract_manifest_secrets_checked(raw, suffix=path.suffix)
    if not extraction.parsed_ok:
        raise ValueError(format_malformed_manifest_message(extraction))
    return manifest, extraction.secrets


def _load_manifest(manifest_path: str) -> dict[str, Any]:
    manifest, _secrets = _load_manifest_and_secrets(manifest_path)
    return manifest
