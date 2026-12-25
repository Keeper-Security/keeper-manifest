"""Tests for manifest.py load_declarative_manifest_string dispatch paths.

Checks representative restored family dispatches return their specific typed models.
Also covers dump_manifest JSON/invalid-format paths and UnsupportedFamilyError.
"""

from __future__ import annotations

import pytest

from keeper_manifest.core.errors import SchemaError
from keeper_manifest.core.manifest import dump_manifest, load_declarative_manifest_string
from keeper_manifest.core.models_ai_token import AiTokenManifestV1
from keeper_manifest.core.models_cloud_jit import CloudJitManifestV1
from keeper_manifest.core.models_compliance import ComplianceBundleManifestV1
from keeper_manifest.core.models_pqc import PqcPolicyManifestV1
from keeper_manifest.core.models_secret_scanner import SecretScannerBridgeManifestV1
from keeper_manifest.core.models_workflow_gate import WorkflowGateManifestV1


def _yaml(schema: str, **extra: object) -> str:
    """Build a minimal valid YAML doc for a family."""
    lines = [f"schema: {schema}", "name: test-manifest", "version: '1'", "manager: keeper-manifest"]
    for k, v in extra.items():
        lines.append(f"{k}: {v}")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Families with a plain minimal doc (no required extra fields)
# ---------------------------------------------------------------------------
_TYPED_DISPATCH_CASES = [
    ("ai-token.v1", AiTokenManifestV1),
    ("pqc-policy.v1", PqcPolicyManifestV1),
    ("workflow-gate.v1", WorkflowGateManifestV1),
    ("cloud-jit.v1", CloudJitManifestV1),
    ("compliance-bundle.v1", ComplianceBundleManifestV1),
    ("secret-scanner-bridge.v1", SecretScannerBridgeManifestV1),
]
assert _TYPED_DISPATCH_CASES, "typed dispatch cases must not be empty"


@pytest.mark.parametrize(("family", "expected_type"), _TYPED_DISPATCH_CASES)
def test_load_declarative_manifest_string_dispatches_family(
    family: str, expected_type: type
) -> None:
    """Family selection must preserve the declared schema and user fields."""
    result = load_declarative_manifest_string(_yaml(family))
    assert type(result) is expected_type
    document = result.model_dump(mode="json", by_alias=True)
    assert document["schema"] == family
    assert document["name"] == "test-manifest"


def test_load_declarative_manifest_string_enterprise_schema_only() -> None:
    """keeper-enterprise.v1 schema uses additionalProperties:false - only schema key allowed."""
    result = load_declarative_manifest_string("schema: keeper-enterprise.v1\n")
    assert result is not None


def test_unsupported_family_raises_schema_error() -> None:
    """Unknown family raises SchemaError (unknown family check in validate_manifest)."""
    raw = "schema: totally-unknown-family.v99\nname: x\nversion: '1'\nmanager: keeper-manifest\n"
    with pytest.raises(SchemaError):
        load_declarative_manifest_string(raw)


def test_load_declarative_manifest_string_bad_schema_value_raises() -> None:
    """A field with wrong type raises SchemaError from JSON schema validation."""
    raw = "schema: pqc-policy.v1\nname: 999\nversion: '1'\nmanager: keeper-manifest\n"
    with pytest.raises(SchemaError):
        load_declarative_manifest_string(raw)


# ---------------------------------------------------------------------------
# dump_manifest: JSON + invalid format paths
# ---------------------------------------------------------------------------
def _minimal_pam_manifest():  # type: ignore[return]
    import yaml

    from keeper_manifest.core.models import Manifest

    raw = (
        "version: '1'\n"
        "name: dump-test\n"
        "gateways:\n"
        "  - uid_ref: gw\n"
        "    name: gw\n"
        "    mode: reference_existing\n"
        "pam_configurations:\n"
        "  - uid_ref: cfg\n"
        "    environment: local\n"
        "    gateway_uid_ref: gw\n"
        "resources: []\n"
    )
    return Manifest.model_validate(yaml.safe_load(raw))


def test_dump_manifest_json_format() -> None:
    manifest = _minimal_pam_manifest()
    out = dump_manifest(manifest, fmt="json")
    assert '"name"' in out
    assert "dump-test" in out


def test_dump_manifest_yaml_format() -> None:
    manifest = _minimal_pam_manifest()
    out = dump_manifest(manifest, fmt="yaml")
    assert "dump-test" in out


def test_dump_manifest_invalid_format_raises() -> None:
    manifest = _minimal_pam_manifest()
    with pytest.raises(ValueError, match="unsupported dump format"):
        dump_manifest(manifest, fmt="toml")
