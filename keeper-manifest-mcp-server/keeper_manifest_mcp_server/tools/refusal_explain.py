"""Explain policy refusals from manifests."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from keeper_manifest_mcp_server.safety import tool_response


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
    manifest = _load_manifest(Path(manifest_path))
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


def _load_manifest(path: Path) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise ValueError(f"manifest must be a mapping: {path}")
    return data


def _primitive(code: str) -> str:
    mapping = {
        "REFUSE.SHARED_CREDENTIAL": "shared_credential",
        "REFUSE.WILDCARD_SCOPE": "wildcard_scope",
        "REFUSE.UNROTATED_AGE": "unrotated_age",
    }
    return mapping.get(code, code.lower().replace(".", "_"))
