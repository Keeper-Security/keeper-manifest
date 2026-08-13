"""Tests for capability 4: jit-access.v1 ↔ rotation-policy.v1 cross-link.

Covers:
- JSON Schema: accept valid rotation_on_release, reject invalid shapes
- Pydantic model: round-trip load with RotationOnRelease
- Cross-ref rule: missing/present rotation-policy.v1 sibling
- Diff: rotation_on_release in after payload; CONFLICT gate when preview disabled
- Preview gate: KEEPER_MANIFEST_PREVIEW=1 suppresses the CONFLICT row
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest

_REPO = Path(__file__).resolve().parents[2]
_SCHEMA_PATH = (
    _REPO
    / "src"
    / "keeper_manifest"
    / "core"
    / "schemas"
    / "jit-access"
    / "jit-access.v1.schema.json"
)
_EXAMPLE_JIT = _REPO / "examples" / "jit" / "jit-access-with-rotation-link.yaml"
_EXAMPLE_ROT = _REPO / "examples" / "rotation" / "rotation-policy-for-jit.yaml"


def _schema() -> dict[str, Any]:
    return json.loads(_SCHEMA_PATH.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Schema accept / reject
# ---------------------------------------------------------------------------


def test_schema_accepts_rotation_on_release_minimal():
    """Valid rotation_on_release with only required policy_ref passes schema."""
    instance = {
        "schema": "jit-access.v1",
        "name": "test",
        "policies": [
            {
                "name": "p1",
                "rotation_on_release": {"policy_ref": "rotation-policy.v1/my-rotation"},
            }
        ],
    }
    jsonschema.Draft202012Validator(_schema()).validate(instance)


def test_schema_accepts_rotation_on_release_with_deferred_seconds():
    instance = {
        "schema": "jit-access.v1",
        "name": "test",
        "policies": [
            {
                "name": "p1",
                "rotation_on_release": {
                    "policy_ref": "rotation-policy.v1/my-rotation",
                    "deferred_seconds": 30,
                },
            }
        ],
    }
    jsonschema.Draft202012Validator(_schema()).validate(instance)


def test_schema_rejects_rotation_on_release_missing_policy_ref():
    """rotation_on_release without policy_ref fails required constraint."""
    instance = {
        "schema": "jit-access.v1",
        "name": "test",
        "policies": [
            {
                "name": "p1",
                "rotation_on_release": {
                    "deferred_seconds": 10,
                },
            }
        ],
    }
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.Draft202012Validator(_schema()).validate(instance)


def test_schema_rejects_rotation_on_release_bad_policy_ref_pattern():
    """policy_ref not matching '^rotation-policy\\.v1/.+' is rejected."""
    instance = {
        "schema": "jit-access.v1",
        "name": "test",
        "policies": [
            {
                "name": "p1",
                "rotation_on_release": {
                    "policy_ref": "wrong-family/my-rotation",
                },
            }
        ],
    }
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.Draft202012Validator(_schema()).validate(instance)


def test_schema_rejects_rotation_on_release_unknown_property():
    """Additional properties under rotation_on_release are rejected."""
    instance = {
        "schema": "jit-access.v1",
        "name": "test",
        "policies": [
            {
                "name": "p1",
                "rotation_on_release": {
                    "policy_ref": "rotation-policy.v1/r",
                    "unknown_key": True,
                },
            }
        ],
    }
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.Draft202012Validator(_schema()).validate(instance)


def test_schema_rejects_negative_deferred_seconds():
    instance = {
        "schema": "jit-access.v1",
        "name": "test",
        "policies": [
            {
                "name": "p1",
                "rotation_on_release": {
                    "policy_ref": "rotation-policy.v1/r",
                    "deferred_seconds": -1,
                },
            }
        ],
    }
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.Draft202012Validator(_schema()).validate(instance)


# ---------------------------------------------------------------------------
# Pydantic model load
# ---------------------------------------------------------------------------


def test_model_load_without_rotation_on_release():
    from keeper_manifest.core.models_jit import JitManifestV1

    m = JitManifestV1(
        **{
            "schema": "jit-access.v1",
            "name": "test",
            "policies": [{"name": "p1"}],
        }
    )
    assert m.policies[0].rotation_on_release is None


def test_model_load_with_rotation_on_release():
    from keeper_manifest.core.models_jit import JitManifestV1, RotationOnRelease

    m = JitManifestV1(
        **{
            "schema": "jit-access.v1",
            "name": "test",
            "policies": [
                {
                    "name": "p1",
                    "rotation_on_release": {
                        "policy_ref": "rotation-policy.v1/my-rotation",
                        "deferred_seconds": 15,
                    },
                }
            ],
        }
    )
    ror = m.policies[0].rotation_on_release
    assert isinstance(ror, RotationOnRelease)
    assert ror.policy_ref == "rotation-policy.v1/my-rotation"
    assert ror.deferred_seconds == 15


def test_model_rotation_on_release_default_deferred_seconds():
    from keeper_manifest.core.models_jit import JitManifestV1

    m = JitManifestV1(
        **{
            "schema": "jit-access.v1",
            "name": "test",
            "policies": [
                {
                    "name": "p1",
                    "rotation_on_release": {
                        "policy_ref": "rotation-policy.v1/r",
                    },
                }
            ],
        }
    )
    assert m.policies[0].rotation_on_release is not None
    assert m.policies[0].rotation_on_release.deferred_seconds == 0


def test_model_rotation_on_release_bad_ref_rejected():
    """Pydantic rejects policy_ref that doesn't match the regex pattern."""
    from pydantic import ValidationError

    from keeper_manifest.core.models_jit import JitManifestV1

    with pytest.raises(ValidationError):
        JitManifestV1(
            **{
                "schema": "jit-access.v1",
                "name": "test",
                "policies": [
                    {
                        "name": "p1",
                        "rotation_on_release": {
                            "policy_ref": "wrong-family/foo",
                        },
                    }
                ],
            }
        )


# ---------------------------------------------------------------------------
# Cross-ref validation rule
# ---------------------------------------------------------------------------


def test_cross_ref_rule_passes_when_rotation_policy_present():
    from keeper_manifest.core.rules import validate_jit_rotation_cross_refs

    jit_doc = {
        "schema": "jit-access.v1",
        "name": "test-jit",
        "policies": [
            {
                "name": "p1",
                "rotation_on_release": {"policy_ref": "rotation-policy.v1/my-rotation"},
            }
        ],
    }
    rotation_doc = {
        "schema": "rotation-policy.v1",
        "name": "my-rotation",
        "policies": [],
    }
    # Should not raise
    validate_jit_rotation_cross_refs(jit_doc, [rotation_doc])


def test_cross_ref_rule_fails_when_rotation_policy_missing():
    from keeper_manifest.core.errors import SchemaError
    from keeper_manifest.core.rules import validate_jit_rotation_cross_refs

    jit_doc = {
        "schema": "jit-access.v1",
        "name": "test-jit",
        "policies": [
            {
                "name": "break-glass",
                "rotation_on_release": {"policy_ref": "rotation-policy.v1/missing-policy"},
            }
        ],
    }
    with pytest.raises(SchemaError) as exc_info:
        validate_jit_rotation_cross_refs(jit_doc, [])

    assert "missing-policy" in exc_info.value.reason
    assert "break-glass" in exc_info.value.reason


def test_cross_ref_rule_passes_with_no_rotation_on_release():
    from keeper_manifest.core.rules import validate_jit_rotation_cross_refs

    jit_doc = {
        "schema": "jit-access.v1",
        "name": "test-jit",
        "policies": [{"name": "p1"}],
    }
    # No siblings needed, no cross-ref declared
    validate_jit_rotation_cross_refs(jit_doc, [])


def test_cross_ref_rule_ignores_non_rotation_policy_siblings():
    from keeper_manifest.core.errors import SchemaError
    from keeper_manifest.core.rules import validate_jit_rotation_cross_refs

    jit_doc = {
        "schema": "jit-access.v1",
        "name": "test",
        "policies": [
            {
                "name": "p1",
                "rotation_on_release": {"policy_ref": "rotation-policy.v1/r"},
            }
        ],
    }
    wrong_sibling = {"schema": "keeper-vault.v1", "name": "r"}
    with pytest.raises(SchemaError):
        validate_jit_rotation_cross_refs(jit_doc, [wrong_sibling])


def test_cross_ref_rule_wrong_rotation_policy_name_fails():
    from keeper_manifest.core.errors import SchemaError
    from keeper_manifest.core.rules import validate_jit_rotation_cross_refs

    jit_doc = {
        "schema": "jit-access.v1",
        "name": "test",
        "policies": [
            {
                "name": "p1",
                "rotation_on_release": {"policy_ref": "rotation-policy.v1/correct-name"},
            }
        ],
    }
    rotation_doc = {"schema": "rotation-policy.v1", "name": "wrong-name"}
    with pytest.raises(SchemaError) as exc_info:
        validate_jit_rotation_cross_refs(jit_doc, [rotation_doc])
    assert "correct-name" in exc_info.value.reason


# ---------------------------------------------------------------------------
# Diff: rotation_on_release field coverage
# ---------------------------------------------------------------------------


def _make_jit_manifest(with_rotation: bool = True) -> Any:
    from keeper_manifest.core.models_jit import JitManifestV1

    policy_data: dict[str, Any] = {
        "name": "break-glass",
        "resources": [{"uid_ref": "res.db-prod", "role": "admin"}],
    }
    if with_rotation:
        policy_data["rotation_on_release"] = {
            "policy_ref": "rotation-policy.v1/prod-rotation",
            "deferred_seconds": 0,
        }
    return JitManifestV1(
        **{"schema": "jit-access.v1", "name": "test-jit", "policies": [policy_data]}
    )


def test_diff_includes_rotation_on_release_in_after_payload(monkeypatch: pytest.MonkeyPatch):
    """rotation_on_release is included in after payload of CREATE rows."""
    monkeypatch.setenv("KEEPER_MANIFEST_PREVIEW", "1")  # suppress CONFLICT gate for this test
    from keeper_manifest.core.diff import ChangeKind
    from keeper_manifest.core.jit_access_diff import compute_jit_access_diff

    manifest = _make_jit_manifest(with_rotation=True)
    changes = compute_jit_access_diff(manifest)

    create_rows = [c for c in changes if c.kind == ChangeKind.CREATE]
    assert len(create_rows) == 1
    after = create_rows[0].after
    assert "rotation_on_release" in after
    assert after["rotation_on_release"]["policy_ref"] == "rotation-policy.v1/prod-rotation"


def test_diff_no_rotation_on_release_field_when_not_set():
    from keeper_manifest.core.diff import ChangeKind
    from keeper_manifest.core.jit_access_diff import compute_jit_access_diff

    manifest = _make_jit_manifest(with_rotation=False)
    changes = compute_jit_access_diff(manifest)

    create_rows = [c for c in changes if c.kind == ChangeKind.CREATE]
    assert len(create_rows) == 1
    assert "rotation_on_release" not in create_rows[0].after


# ---------------------------------------------------------------------------
# Apply gate: CONFLICT row emitted without preview opt-in
# ---------------------------------------------------------------------------


def test_diff_emits_conflict_for_rotation_on_release_without_preview(
    monkeypatch: pytest.MonkeyPatch,
):
    """Without KEEPER_MANIFEST_PREVIEW, rotation_on_release produces a CONFLICT row."""
    monkeypatch.delenv("KEEPER_MANIFEST_PREVIEW", raising=False)
    from keeper_manifest.core.diff import ChangeKind
    from keeper_manifest.core.jit_access_diff import (
        _ROTATION_ON_RELEASE_CONFLICT_REASON,
        compute_jit_access_diff,
    )

    manifest = _make_jit_manifest(with_rotation=True)
    changes = compute_jit_access_diff(manifest)

    conflict_rows = [c for c in changes if c.kind == ChangeKind.CONFLICT]
    assert len(conflict_rows) == 1
    assert conflict_rows[0].resource_type == "jit_rotation_on_release"
    assert _ROTATION_ON_RELEASE_CONFLICT_REASON in (conflict_rows[0].reason or "")


def test_diff_suppresses_conflict_when_keeper_manifest_preview_enabled(
    monkeypatch: pytest.MonkeyPatch,
):
    """With KEEPER_MANIFEST_PREVIEW=1, rotation_on_release CONFLICT row is suppressed."""
    monkeypatch.setenv("KEEPER_MANIFEST_PREVIEW", "1")
    from keeper_manifest.core.diff import ChangeKind
    from keeper_manifest.core.jit_access_diff import compute_jit_access_diff

    manifest = _make_jit_manifest(with_rotation=True)
    changes = compute_jit_access_diff(manifest)

    conflict_rows = [
        c
        for c in changes
        if c.kind == ChangeKind.CONFLICT and "rotation_on_release" in (c.resource_type or "")
    ]
    assert conflict_rows == [], "CONFLICT gate should be suppressed with KEEPER_MANIFEST_PREVIEW=1"


def test_diff_no_conflict_when_rotation_not_set():
    """No CONFLICT row when rotation_on_release is absent."""
    from keeper_manifest.core.diff import ChangeKind
    from keeper_manifest.core.jit_access_diff import compute_jit_access_diff

    manifest = _make_jit_manifest(with_rotation=False)
    changes = compute_jit_access_diff(manifest)
    conflict_rows = [c for c in changes if c.kind == ChangeKind.CONFLICT]
    assert conflict_rows == []


# ---------------------------------------------------------------------------
# Preview gate detector
# ---------------------------------------------------------------------------


def test_preview_detector_finds_rotation_on_release():
    from keeper_manifest.core.preview import detect_jit_rotation_on_release

    manifest = {
        "schema": "jit-access.v1",
        "name": "test",
        "policies": [
            {
                "name": "p1",
                "rotation_on_release": {"policy_ref": "rotation-policy.v1/r"},
            }
        ],
    }
    hits = detect_jit_rotation_on_release(manifest)
    assert len(hits) == 1
    assert "p1" in hits[0]
    assert "preview-gated" in hits[0]


def test_preview_detector_empty_for_non_jit_manifest():
    from keeper_manifest.core.preview import detect_jit_rotation_on_release

    manifest = {"schema": "keeper-vault.v1", "name": "vault"}
    assert detect_jit_rotation_on_release(manifest) == []


def test_preview_detector_empty_when_no_rotation_on_release():
    from keeper_manifest.core.preview import detect_jit_rotation_on_release

    manifest = {
        "schema": "jit-access.v1",
        "name": "test",
        "policies": [{"name": "p1"}],
    }
    assert detect_jit_rotation_on_release(manifest) == []


# ---------------------------------------------------------------------------
# Example files load and diff correctly
# ---------------------------------------------------------------------------


def test_example_jit_with_rotation_link_loads(monkeypatch: pytest.MonkeyPatch):
    """The paired example YAML round-trips through the model."""
    import yaml

    from keeper_manifest.core.models_jit import JitManifestV1, RotationOnRelease

    monkeypatch.setenv("KEEPER_MANIFEST_PREVIEW", "1")
    data = yaml.safe_load(_EXAMPLE_JIT.read_text())
    manifest = JitManifestV1(**data)
    assert manifest.schema_ == "jit-access.v1"
    policies_with_rotation = [p for p in manifest.policies if p.rotation_on_release is not None]
    assert len(policies_with_rotation) >= 1
    ror = policies_with_rotation[0].rotation_on_release
    assert isinstance(ror, RotationOnRelease)
    assert ror.policy_ref.startswith("rotation-policy.v1/")


def test_example_rotation_policy_for_jit_loads():
    import yaml

    from keeper_manifest.core.models_rotation import RotationPolicyManifestV1

    data = yaml.safe_load(_EXAMPLE_ROT.read_text())
    manifest = RotationPolicyManifestV1(**data)
    assert manifest.schema_ == "rotation-policy.v1"
    assert len(manifest.policies) >= 1
