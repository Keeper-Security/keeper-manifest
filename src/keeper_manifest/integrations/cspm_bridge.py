"""CSPM remediation bridge - deprecated HTTP webhook receiver for CSPM finding payloads.

.. deprecated::
   Bespoke webhook reception in ``cspm_bridge.py`` is deprecated in favor of
   official **Keeper Encrypter** + Commander 18.1.9 ``pam cnapp``
   (``PAMCnappConfigCommand`` / ``PAMCnappQueueCommand``, KC-1290) wired via the
   ``cnapp`` block in ``cspm-remediation.v1``. Retained for offline normalization
   and backward compatibility.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from typing import Any

from keeper_manifest.core.resource_limits import (
    ResourceLimitError,
    ensure_payload_within_limit,
    json_loads_limited,
    positive_int_env,
)

DEFAULT_WEBHOOK_PAYLOAD_BYTES = 1_048_576
DEFAULT_WEBHOOK_JSON_DEPTH = 32
_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


class CspmBridgeError(Exception):
    """Raised when a CSPM webhook cannot be authenticated or parsed."""


def _max_webhook_payload_bytes() -> int:
    return positive_int_env("KEEPER_MANIFEST_CSPM_MAX_WEBHOOK_BYTES", DEFAULT_WEBHOOK_PAYLOAD_BYTES)


def _max_webhook_json_depth() -> int:
    return positive_int_env("KEEPER_MANIFEST_CSPM_MAX_JSON_DEPTH", DEFAULT_WEBHOOK_JSON_DEPTH)


class CspmFinding:
    """Normalized CSPM finding from any source."""

    def __init__(
        self,
        finding_type: str,
        severity: str,
        resource_id: str,
        description: str,
        raw: dict[str, Any],
    ) -> None:
        self.finding_type = finding_type
        self.severity = severity
        self.resource_id = resource_id
        self.description = description
        self.raw = raw


def _normalize_wiz(payload: dict[str, Any]) -> list[CspmFinding]:
    """Parse Wiz webhook payload into normalized findings."""
    findings: list[CspmFinding] = []
    for issue in payload.get("issues", []):
        if not isinstance(issue, dict):
            continue
        resource = issue.get("resource") or {}
        res_id = resource.get("id", "") if isinstance(resource, dict) else ""
        sev_raw = issue.get("severity", "medium")
        sev = str(sev_raw).lower() if sev_raw is not None else "medium"
        findings.append(
            CspmFinding(
                finding_type=str(issue.get("type", "UNKNOWN")),
                severity=sev,
                resource_id=str(res_id),
                description=str(issue.get("title", "")),
                raw=issue,
            )
        )
    return findings


def _normalize_orca(payload: dict[str, Any]) -> list[CspmFinding]:
    """Parse Orca webhook payload."""
    findings: list[CspmFinding] = []
    for alert in payload.get("alerts", []):
        if not isinstance(alert, dict):
            continue
        sev_raw = alert.get("severity_level", "medium")
        sev = str(sev_raw).lower() if sev_raw is not None else "medium"
        findings.append(
            CspmFinding(
                finding_type=str(alert.get("category", "UNKNOWN")),
                severity=sev,
                resource_id=str(alert.get("asset_unique_id", "")),
                description=str(alert.get("description", "")),
                raw=alert,
            )
        )
    return findings


def _normalize_generic(payload: dict[str, Any]) -> list[CspmFinding]:
    """Parse generic webhook (must have finding_type, severity, resource_id)."""
    if "finding_type" in payload:
        sev_raw = payload.get("severity", "medium")
        sev = str(sev_raw).lower() if sev_raw is not None else "medium"
        return [
            CspmFinding(
                finding_type=str(payload["finding_type"]),
                severity=sev,
                resource_id=str(payload.get("resource_id", "")),
                description=str(payload.get("description", "")),
                raw=dict(payload),
            )
        ]
    return []


def normalize_payload(payload: dict[str, Any], source: str = "generic") -> list[CspmFinding]:
    """Route payload to source-specific normalizer."""
    if source == "wiz":
        return _normalize_wiz(payload)
    if source == "orca":
        return _normalize_orca(payload)
    return _normalize_generic(payload)


def verify_hmac(body: bytes, signature: str, secret: str) -> bool:
    """Verify HMAC-SHA256 webhook signature."""
    expected = hmac.new(secret.encode("utf-8"), body, digestmod=hashlib.sha256).hexdigest()
    prefixed = signature if signature.startswith("sha256=") else f"sha256={signature}"
    return hmac.compare_digest(f"sha256={expected}", prefixed)


def _severity_at_least(actual: str, minimum: str) -> bool:
    return _SEVERITY_RANK.get(actual.lower(), 0) >= _SEVERITY_RANK.get(minimum.lower(), 0)


def _matching_rule(
    finding: CspmFinding,
    remediation_rules: list[dict[str, Any]],
) -> dict[str, Any] | None:
    for rule in remediation_rules:
        rule_type = str(rule.get("finding_type", "*"))
        if rule_type not in {"*", finding.finding_type}:
            continue
        minimum = str(rule.get("min_severity", "low"))
        if not _severity_at_least(finding.severity, minimum):
            continue
        return rule
    return None


def handle_webhook(
    raw_body: bytes,
    signature: str,
    *,
    remediation_rules: list[dict[str, Any]],
    source: str = "generic",
    dry_run: bool = True,
) -> dict[str, Any]:
    """Authenticate, normalize, and map a CSPM webhook to remediation manifests."""
    try:
        ensure_payload_within_limit(
            raw_body,
            max_bytes=_max_webhook_payload_bytes(),
            label="CSPM webhook payload",
            limit_name="KEEPER_MANIFEST_CSPM_MAX_WEBHOOK_BYTES",
        )
    except ResourceLimitError as exc:
        raise CspmBridgeError(str(exc)) from exc

    secret = os.environ.get("CSPM_WEBHOOK_SECRET", "")
    if not secret:
        raise CspmBridgeError(
            "CSPM_WEBHOOK_SECRET is not set - refusing to process webhook without HMAC "
            "verification. Set this env var to the shared secret configured on the webhook."
        )
    if not verify_hmac(raw_body, signature, secret):
        raise CspmBridgeError("HMAC verification failed - CSPM webhook rejected")

    try:
        payload = json_loads_limited(
            raw_body,
            max_bytes=_max_webhook_payload_bytes(),
            max_depth=_max_webhook_json_depth(),
            label="CSPM webhook payload",
            byte_limit_name="KEEPER_MANIFEST_CSPM_MAX_WEBHOOK_BYTES",
            depth_limit_name="KEEPER_MANIFEST_CSPM_MAX_JSON_DEPTH",
        )
    except (json.JSONDecodeError, ResourceLimitError) as exc:
        raise CspmBridgeError(f"invalid CSPM payload: {exc}") from exc
    if not isinstance(payload, dict):
        raise CspmBridgeError("invalid CSPM payload: JSON root must be an object")

    findings = normalize_payload(payload, source=source)
    remediations: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    for finding in findings:
        rule = _matching_rule(finding, remediation_rules)
        if rule is None:
            skipped.append(
                {
                    "finding_type": finding.finding_type,
                    "resource_id": finding.resource_id,
                    "reason": "no_matching_rule",
                }
            )
            continue
        action = str(rule.get("action", "review"))
        remediations.append(
            {
                "finding_type": finding.finding_type,
                "resource_id": finding.resource_id,
                "severity": finding.severity,
                "action": action,
                "manifest": generate_remediation_stub(finding, action=action),
            }
        )

    return {
        "action": "remediate" if remediations else "skip",
        "dry_run": dry_run,
        "source": source,
        "findings": len(findings),
        "remediations": remediations,
        "skipped": skipped,
        "exit_code": 2 if remediations else 0,
    }


def _resource_uid_suffix(resource_id: str, max_len: int = 32) -> str:
    slug = resource_id.lower().replace("/", "-").strip("-") or "unknown"
    return slug[:max_len]


def generate_remediation_stub(finding: CspmFinding, action: str) -> dict[str, Any]:
    """Generate a minimal Keeper Manifest manifest stub for a CSPM finding."""
    suffix = _resource_uid_suffix(finding.resource_id)
    return {
        "schema": "pam-environment.v1",
        "name": f"cspm-remediation-{suffix[:8]}",
        "version": "1",
        "# CSPM finding": finding.finding_type,
        "# Resource": finding.resource_id,
        "# Severity": finding.severity,
        "# Suggested action": action,
        "# next_action": "Review and apply this manifest to remediate the finding.",
        "resources": [
            {
                "uid_ref": f"discovered.{suffix}",
                "title": finding.description[:60],
                "# keeper_uid_hint": "fill in after keeper-manifest discover",
            }
        ],
    }
