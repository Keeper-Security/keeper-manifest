"""SARIF formatter for credential migration scan findings."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from keeper_manifest import __version__
from keeper_manifest.migrate.scanner import CredentialCandidate

_SARIF_SCHEMA = "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0-rtm.5.json"

_SEVERITY_TO_RULE = {
    "CRITICAL": "KM001",
    "HIGH": "KM002",
    "MEDIUM": "KM003",
    "LOW": "KM004",
}

_SEVERITY_TO_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "warning",
    "MEDIUM": "note",
    "LOW": "note",
}

_RULES = [
    {
        "id": "KM001",
        "name": "critical-hardcoded-secret",
        "shortDescription": {"text": "Critical hardcoded credential"},
        "helpUri": "https://github.com/Keeper-Security/keeper-manifest",
    },
    {
        "id": "KM002",
        "name": "high-hardcoded-secret",
        "shortDescription": {"text": "High-risk hardcoded credential"},
        "helpUri": "https://github.com/Keeper-Security/keeper-manifest",
    },
    {
        "id": "KM003",
        "name": "medium-hardcoded-secret",
        "shortDescription": {"text": "Medium-risk hardcoded credential"},
        "helpUri": "https://github.com/Keeper-Security/keeper-manifest",
    },
    {
        "id": "KM004",
        "name": "low-hardcoded-secret",
        "shortDescription": {"text": "Low-risk hardcoded credential"},
        "helpUri": "https://github.com/Keeper-Security/keeper-manifest",
    },
]


def format_sarif(candidates: list[CredentialCandidate]) -> str:
    """Return SARIF 2.1.0 JSON for credential scan candidates."""
    payload = {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "keeper-manifest",
                        "version": __version__,
                        "rules": _RULES,
                    }
                },
                "results": [_result(candidate) for candidate in candidates],
            }
        ],
    }
    return json.dumps(payload, indent=2)


def _result(candidate: CredentialCandidate) -> dict[str, Any]:
    severity = candidate.severity.upper()
    return {
        "ruleId": _SEVERITY_TO_RULE.get(severity, "KM004"),
        "level": _SEVERITY_TO_LEVEL.get(severity, "note"),
        "message": {
            "text": (
                f"Hardcoded credential detected: {candidate.key_name} ({candidate.pattern_type})"
            )
        },
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": _artifact_uri(candidate.file)},
                    "region": {
                        "startLine": candidate.line_number,
                        "startColumn": candidate.col + 1,
                    },
                }
            }
        ],
    }


def _artifact_uri(path: Path) -> str:
    return path.as_posix()
