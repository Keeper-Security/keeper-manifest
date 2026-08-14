"""SBOM formatters for Keeper Manifest compliance snapshots."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

_FAMILY_COMPONENT_TYPES = {
    "keeper-vault.v1": "data",
    "pam-environment.v1": "device",
    "keeper-enterprise.v1": "container",
    "keeper-ksm.v1": "application",
}

_FAMILY_GROUPS = {
    "keeper-vault.v1": "keeper-vault",
    "pam-environment.v1": "keeper-pam",
    "keeper-enterprise.v1": "keeper-enterprise",
    "keeper-ksm.v1": "keeper-ksm",
}

_PAM_RESOURCE_TYPES = {"machine", "database", "directory", "remote_browser", "gateway"}


def component_type_for_family(family: str) -> str:
    """Map Keeper Manifest families to SBOM component types."""
    return _FAMILY_COMPONENT_TYPES.get(family, "data")


def build_spdx_document(
    resources: Mapping[str, Sequence[Mapping[str, Any]]],
    metadata: Mapping[str, Any],
) -> dict[str, Any]:
    """Build an SPDX 2.3 JSON document for Keeper-managed state."""
    packages = []
    used_ids: set[str] = set()
    for component in _components(resources):
        spdx_id = _unique_spdx_id(component["uid"], used_ids)
        packages.append(
            {
                "SPDXID": spdx_id,
                "name": component["name"],
                "packageType": _spdx_package_type(component),
                "componentType": component["type"],
                "supplier": _supplier(metadata),
                "versionInfo": f"keeper-manifest:{metadata.get('keeper_manifest_version', '')}",
            }
        )

    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "keeper-manifest-state",
        "documentNamespace": "https://keepersecurity.com/keeper-manifest/sbom/state",
        "packages": packages,
    }


def build_cyclonedx_bom(
    resources: Mapping[str, Sequence[Mapping[str, Any]]],
    metadata: Mapping[str, Any],
) -> dict[str, Any]:
    """Build a CycloneDX 1.6 JSON BOM for Keeper-managed state."""
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {
            "timestamp": metadata.get("timestamp", ""),
            "component": {
                "type": "application",
                "name": "keeper-manifest-state",
                "version": str(metadata.get("keeper_manifest_version", "")),
            },
        },
        "components": [
            {
                "type": component["type"],
                "name": component["name"],
                "group": component["group"],
            }
            for component in _components(resources)
        ],
    }


def _components(resources: Mapping[str, Sequence[Mapping[str, Any]]]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for raw_family, rows in resources.items():
        family = _normalize_family(raw_family)
        prefix = family.removesuffix(".v1")
        group = _FAMILY_GROUPS.get(family, "keeper-manifest")
        component_type = component_type_for_family(family)
        for idx, row in enumerate(rows):
            title = _resource_title(row, fallback=f"{raw_family}-{idx + 1}")
            uid = _resource_uid(row, fallback=title)
            out.append(
                {
                    "family": family,
                    "type": component_type,
                    "group": group,
                    "name": f"{prefix}/{title}",
                    "uid": uid,
                }
            )
    return out


def _normalize_family(value: str) -> str:
    if value in _PAM_RESOURCE_TYPES:
        return "pam-environment.v1"
    return value


def _spdx_package_type(component: Mapping[str, str]) -> str:
    if component.get("family") == "pam-environment.v1":
        return "security-infrastructure"
    return component.get("type", "data")


def _resource_title(row: Mapping[str, Any], *, fallback: str) -> str:
    for key in ("title", "name", "uid_ref", "uid", "record_uid"):
        value = row.get(key)
        if value:
            return str(value)
    return fallback


def _resource_uid(row: Mapping[str, Any], *, fallback: str) -> str:
    for key in ("uid_ref", "uid", "record_uid", "id"):
        value = row.get(key)
        if value:
            return str(value)
    return fallback


def _unique_spdx_id(raw: str, used: set[str]) -> str:
    base = "SPDXRef-" + re.sub(r"[^A-Za-z0-9.-]+", "-", raw).strip("-")
    if base == "SPDXRef-":
        base = "SPDXRef-component"
    candidate = base
    suffix = 2
    while candidate in used:
        candidate = f"{base}-{suffix}"
        suffix += 1
    used.add(candidate)
    return candidate


def _supplier(metadata: Mapping[str, Any]) -> str:
    tenant = str(metadata.get("tenant") or "").strip()
    return f"Organization: {tenant}" if tenant else "NOASSERTION"
