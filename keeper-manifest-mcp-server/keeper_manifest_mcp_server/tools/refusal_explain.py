"""Explain policy refusals from manifests."""

from __future__ import annotations

from typing import Any

import yaml
from keeper_manifest.core.resource_limits import ResourceLimitError, read_text_limited

from keeper_manifest_mcp_server.paths import manifest_max_bytes, resolve_safe_manifest_path
from keeper_manifest_mcp_server.safety import tool_response

_MAX_MANIFEST_BYTES_ENV = "KEEPER_MANIFEST_MCP_MAX_MANIFEST_BYTES"


def refusal_explain(manifest_path: str) -> dict[str, Any]:
    """Explain why the refusal pack rejects a manifest."""
    return tool_response(lambda: {"refusals": _refusal_rows(manifest_path)})


def policy_check(manifest_path: str) -> dict[str, Any]:
    """Return aggregated refusal-pack output for a manifest."""

    def _check() -> dict[str, Any]:
        refusals = _refusal_rows(manifest_path)
        return {
            "status": "refused" if refusals else "ok",
            "pack": "baseline-2026",
            "refusals": refusals,
            "mutation": False,
        }

    return tool_response(_check)


def _refusal_rows(manifest_path: str) -> list[dict[str, str]]:
    manifest = _load_manifest(manifest_path)
    return _fallback_validate(manifest)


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
    path = resolve_safe_manifest_path(manifest_path)
    try:
        raw = read_text_limited(
            path,
            max_bytes=manifest_max_bytes(),
            label="manifest",
            limit_name=_MAX_MANIFEST_BYTES_ENV,
        )
    except ResourceLimitError as exc:
        raise ValueError(str(exc)) from exc
    data = yaml.safe_load(raw) or {}
    if not isinstance(data, dict):
        raise ValueError("manifest must be a mapping")
    return data


def _primitive(code: str) -> str:
    mapping = {
        "REFUSE.SHARED_CREDENTIAL": "shared_credential",
        "REFUSE.WILDCARD_SCOPE": "wildcard_scope",
        "REFUSE.UNROTATED_AGE": "unrotated_age",
    }
    return mapping.get(code, code.lower().replace(".", "_"))
