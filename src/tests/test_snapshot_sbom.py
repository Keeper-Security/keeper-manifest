"""Tests for snapshot SBOM formatters."""

from __future__ import annotations

from keeper_manifest.core.sbom import (
    build_cyclonedx_bom,
    build_spdx_document,
    component_type_for_family,
)


def _metadata() -> dict[str, object]:
    return {
        "keeper_manifest_version": "0.1.0",
        "tenant": "Acme Corp",
        "timestamp": "2026-05-17T13:45:00+00:00",
    }


def test_snapshot_spdx_valid_structure() -> None:
    doc = build_spdx_document(
        {
            "pam-environment.v1": [
                {"uid_ref": "pam-env-prod", "title": "prod-gateway"},
            ]
        },
        _metadata(),
    )

    assert doc["spdxVersion"] == "SPDX-2.3"
    assert doc["dataLicense"] == "CC0-1.0"
    assert doc["SPDXID"] == "SPDXRef-DOCUMENT"
    assert doc["name"] == "keeper-manifest-state"
    assert doc["packages"][0]["SPDXID"] == "SPDXRef-pam-env-prod"
    assert doc["packages"][0]["name"] == "pam-environment/prod-gateway"
    assert doc["packages"][0]["supplier"] == "Organization: Acme Corp"


def test_snapshot_cyclonedx_valid_structure() -> None:
    bom = build_cyclonedx_bom(
        {
            "pam-environment.v1": [
                {"uid_ref": "pam-env-prod", "title": "prod-gateway"},
            ]
        },
        _metadata(),
    )

    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.6"
    assert bom["metadata"]["component"]["name"] == "keeper-manifest-state"
    assert bom["components"][0] == {
        "type": "device",
        "name": "pam-environment/prod-gateway",
        "group": "keeper-pam",
    }


def test_snapshot_maps_families_to_component_types() -> None:
    assert component_type_for_family("keeper-vault.v1") == "data"
    assert component_type_for_family("pam-environment.v1") == "device"
    assert component_type_for_family("keeper-enterprise.v1") == "container"
    assert component_type_for_family("keeper-ksm.v1") == "application"
