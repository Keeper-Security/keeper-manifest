"""Validation coverage for ``examples/**/*.yaml`` manifests."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from keeper_manifest.core.manifest import read_manifest_document
from keeper_manifest.core.schema import validate_manifest

REPO_ROOT = Path(__file__).resolve().parents[2]
EXAMPLES_DIR = REPO_ROOT / "examples"

# Root-level examples (original subset)
EXAMPLE_MANIFESTS: tuple[Path, ...] = tuple(sorted(EXAMPLES_DIR.glob("*.yaml")))

# All examples including subdirectories (broader coverage)
ALL_EXAMPLE_MANIFESTS: tuple[Path, ...] = tuple(
    sorted([*EXAMPLES_DIR.rglob("*.yaml"), *EXAMPLES_DIR.rglob("*.yml")])
)

GALLERY_EXAMPLES: tuple[Path, ...] = tuple(
    EXAMPLES_DIR / path
    for path in (
        "pam/acme-pam-gateway.yaml",
        "pam/acme-rotation.yaml",
        "pam/acme-jit-access.yaml",
        "enterprise/acme-enterprise-setup.yaml",
        "enterprise/acme-policy.yaml",
        "enterprise/acme-scim.yaml",
        "enterprise/acme-enterprise-api-key.yaml",
        "ksm/acme-ksm-apps.yaml",
        "ksm/acme-ksm-pipeline.yaml",
        "siem/acme-siem-alerts.yaml",
        "integrations/acme-webhook-routing.yaml",
        "compliance/acme-compliance-bundle.yaml",
        "k8s/acme-eso.yaml",
        "terraform/acme-terraform.yaml",
    )
)


def _example_id(manifest_path: Path) -> str:
    try:
        return str(manifest_path.relative_to(EXAMPLES_DIR))
    except ValueError:
        return manifest_path.name


def test_root_examples_exist() -> None:
    assert len(EXAMPLE_MANIFESTS) >= 10


def test_all_examples_exist() -> None:
    assert len(ALL_EXAMPLE_MANIFESTS) >= 30


def test_all_registry_families_have_example() -> None:
    """Every registered family must have at least one schema-field example."""
    from scripts.coverage.capability_audit import example_schema_coverage

    coverage = example_schema_coverage(EXAMPLES_DIR)

    assert coverage["missing"] == []
    assert coverage["extra"] == []


def test_gallery_examples_exist() -> None:
    missing = [
        str(path.relative_to(EXAMPLES_DIR)) for path in GALLERY_EXAMPLES if not path.is_file()
    ]

    assert missing == []


@pytest.mark.parametrize("manifest_path", EXAMPLE_MANIFESTS, ids=_example_id)
def test_root_example_validate_manifest_succeeds(manifest_path: Path) -> None:
    document = read_manifest_document(manifest_path)

    family = validate_manifest(document)

    assert family


@pytest.mark.parametrize("manifest_path", ALL_EXAMPLE_MANIFESTS, ids=_example_id)
def test_all_examples_validate_manifest_succeeds(manifest_path: Path) -> None:
    """Every example YAML in any subdirectory must pass JSON Schema validation."""
    from keeper_manifest.core.errors import SchemaError

    documents = [
        document
        for document in yaml.safe_load_all(manifest_path.read_text())
        if isinstance(document, dict) and "schema" in document
    ]
    if not documents:
        pytest.skip(f"{manifest_path.name} has no schema document")

    for document in documents:
        try:
            family = validate_manifest(document)
        except SchemaError as exc:
            if "packaged schema not found" in str(exc):
                pytest.skip(f"schema for {manifest_path.name} removed - skipping")
            raise

        assert family, f"{manifest_path.name} returned empty family"
