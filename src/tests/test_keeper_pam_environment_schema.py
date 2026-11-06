"""pam-environment.v1 live-proof schema annotation tests."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

_REPO = Path(__file__).resolve().parents[2]
_SCHEMA_PATH = (
    _REPO
    / "src"
    / "keeper_manifest"
    / "core"
    / "schemas"
    / "pam-environment"
    / "pam-environment.v1.schema.json"
)


def _schema() -> dict[str, Any]:
    return json.loads(_SCHEMA_PATH.read_text(encoding="utf-8"))


def test_pam_environment_live_proof_status_and_evidence_paths_resolve() -> None:
    proof = _schema()["x-keeper-live-proof"]

    assert proof["status"] == "live-proven"
    assert "scripts/smoke/scenarios.py" in proof["evidence"]
    for evidence_path in proof["evidence"]:
        if "sanitized.json" in evidence_path:
            continue
        if (
            evidence_path.startswith("docs/live-proof/")
            and not (_REPO / "docs/live-proof").is_dir()
        ):
            continue
        assert (_REPO / evidence_path).exists(), (
            f"x-keeper-live-proof.evidence references missing path: {evidence_path}"
        )


def test_pam_environment_schema_has_required_version_and_name() -> None:
    schema = _schema()
    assert "version" in schema["required"]
    assert "name" in schema["required"]


def test_pam_environment_schema_title_is_set() -> None:
    schema = _schema()
    assert schema.get("title") is not None
    assert len(schema["title"]) > 0


def test_pam_environment_schema_has_expected_top_level_properties() -> None:
    schema = _schema()
    expected = {"version", "name", "gateways", "pam_configurations", "resources"}
    actual = set(schema.get("properties", {}).keys())
    assert expected.issubset(actual)


def test_pam_environment_schema_additional_properties_false() -> None:
    schema = _schema()
    assert schema.get("additionalProperties") is False


def test_pam_remote_browser_schema_exposes_rbi_file_transfer_and_persistence_fields() -> None:
    connection = _schema()["$defs"]["pam_remote_browser"]["properties"]["pam_settings"][
        "properties"
    ]["connection"]["properties"]

    assert "allow_file_uploads" in connection
    assert "allow_file_downloads" in connection
    assert connection["session_persistence"]["enum"] == ["none", "user", "resource"]


def test_connection_base_schema_exposes_scrollback_rotate_and_clear_launch_user() -> None:
    connection = _schema()["$defs"]["connection_base"]["properties"]

    assert "clear_launch_user" in connection
    assert "scrollback" in connection
    assert "rotate_on_termination" in connection
    assert connection["scrollback"]["type"] == "integer"
    assert connection["scrollback"]["minimum"] == 1


def test_connection_ai_schema_is_guarded_and_exposed() -> None:
    ai_schema = _schema()["$defs"]["connection_ai_settings"]
    connection = _schema()["$defs"]["connection_base"]["properties"]

    assert connection["ai"]["$ref"] == "#/$defs/connection_ai_settings"
    assert ai_schema["x-keeper-live-proof"]["status"] == "guarded"
