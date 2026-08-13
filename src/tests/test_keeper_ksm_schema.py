"""keeper-ksm.v1 live-proof schema annotation tests.

Points at the active registry schema: ksm/ksm.v1.schema.json.
The old keeper-ksm/keeper-ksm.v1.schema.json stub was a registry-orphan
and has been deleted (D.1, parent-approved).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest

_REPO = Path(__file__).resolve().parents[2]
_SCHEMA_PATH = _REPO / "src" / "keeper_manifest" / "core" / "schemas" / "ksm" / "ksm.v1.schema.json"


def _schema() -> dict[str, Any]:
    return json.loads(_SCHEMA_PATH.read_text(encoding="utf-8"))


def test_keeper_ksm_live_proof_status() -> None:
    """Live-proof status reflects partial live app create and pending live re-smoke."""
    proof = _schema()["x-keeper-live-proof"]
    assert proof["status"] == "partial-live"
    assert proof["since_pin"] == "89047920a0df857e01fb59adcb0bfb9fa6db70bf"
    assert "live apply/re-plan re-smoke is still pending" in proof["notes"]


def test_keeper_ksm_schema_has_title_and_type() -> None:
    schema = _schema()
    assert schema.get("title") == "keeper-ksm.v1"
    assert schema.get("type") == "object"


def test_keeper_ksm_schema_has_required_fields() -> None:
    schema = _schema()
    required = schema.get("required", [])
    assert len(required) > 0
    assert "schema" in required


@pytest.mark.skip(
    reason="docs/live-proof/ artefacts not yet regenerated; "
    "re-pin and unskip once a fresh live-smoke transcript lands (Y₁.5)."
)
def test_keeper_ksm_evidence_artifact_shape_and_leak_check() -> None:
    from keeper_manifest.cli._sanitize_utils import secret_leak_check

    evidence = _REPO / _schema()["x-keeper-live-proof"]["evidence"]
    raw = evidence.read_text(encoding="utf-8")
    data = json.loads(raw)

    assert secret_leak_check(raw) == []
    assert data["family"] == "keeper-ksm.v1"
    assert data["scenario"] == "ksmLoginHelperBootstrapRoundTrip"


def test_keeper_ksm_schema_rejects_additional_properties() -> None:
    """Rich ksm.v1.schema.json has additionalProperties:false at top level."""
    instance = {"schema": "keeper-ksm.v1", "unsupported_field": {"x": 1}}
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.Draft202012Validator(_schema()).validate(instance)


def test_keeper_ksm_live_proof_since_pin_matches_short_commit_hex() -> None:
    proof = _schema()["x-keeper-live-proof"]
    assert isinstance(proof.get("since_pin"), str)
    assert len(proof["since_pin"]) >= 40
    assert all(c in "0123456789abcdef" for c in proof["since_pin"].lower())


def test_keeper_ksm_schema_version_id_and_const() -> None:
    schema = _schema()
    schema_field = schema["properties"]["schema"]
    assert schema_field.get("type") == "string"
    assert schema_field["const"] == "keeper-ksm.v1"
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"


def test_keeper_ksm_schema_has_apps_and_tokens_properties() -> None:
    """Rich schema exposes apps[], tokens[], clients[] arrays (unlike stub)."""
    props = _schema()["properties"]
    assert "apps" in props
    assert "tokens" in props
    assert props["apps"]["type"] == "array"
    assert props["tokens"]["type"] == "array"


def test_keeper_ksm_schema_has_target_mc_property() -> None:
    """Y₁.1: target_mc was added to the rich schema."""
    props = _schema()["properties"]
    assert "target_mc" in props
