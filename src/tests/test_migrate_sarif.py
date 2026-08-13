"""SARIF output tests for ``keeper-manifest migrate scan``."""

from __future__ import annotations

import json
from pathlib import Path

from keeper_manifest.migrate.sarif import format_sarif
from keeper_manifest.migrate.scanner import CredentialCandidate


def _candidate(tmp_path: Path, severity: str) -> CredentialCandidate:
    return CredentialCandidate(
        file=tmp_path / f"{severity.lower()}.env",
        line_number=5,
        key_name=f"{severity}_TOKEN",
        value_preview="abcd***",
        confidence=0.9,
        pattern_type="env_var",
        file_type="dotenv",
        context=f"{severity}_TOKEN=abcd***",
        severity=severity,
        col=2,
    )


def test_sarif_output_valid_structure(tmp_path: Path) -> None:
    payload = json.loads(format_sarif([_candidate(tmp_path, "CRITICAL")]))

    assert payload["version"] == "2.1.0"
    assert payload["$schema"].endswith("sarif-2.1.0-rtm.5.json")
    run = payload["runs"][0]
    assert run["tool"]["driver"]["name"] == "keeper-manifest"
    assert run["results"][0]["ruleId"] == "KM001"
    location = run["results"][0]["locations"][0]["physicalLocation"]
    assert location["region"]["startLine"] == 5


def test_sarif_maps_severity_to_level(tmp_path: Path) -> None:
    payload = json.loads(
        format_sarif(
            [
                _candidate(tmp_path, "CRITICAL"),
                _candidate(tmp_path, "HIGH"),
                _candidate(tmp_path, "MEDIUM"),
            ]
        )
    )

    assert [result["level"] for result in payload["runs"][0]["results"]] == [
        "error",
        "warning",
        "note",
    ]
