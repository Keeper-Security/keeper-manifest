"""Keeper Manifest package root.

The semver-protected stable API is intentionally small. Names exported
through ``__all__`` are the stable surface consumed by the shim wrappers and
external embedders; other Keeper Manifest modules remain importable through
their module paths without being part of that stability contract.
"""

from __future__ import annotations

from importlib import metadata

from keeper_manifest import api as api
from keeper_manifest import shim as shim
from keeper_manifest.core.domains.ksm.models_ksm import KsmManifestV1
from keeper_manifest.core.domains.policy.models_policy import PolicyManifestV1
from keeper_manifest.core.sharing_models import SharingManifestV1
from keeper_manifest.core.vault_models import VaultManifestV1


def _package_version() -> str:
    try:
        return metadata.version("keeper-manifest")
    except metadata.PackageNotFoundError:
        pass
    return "1.1.3"  # x-release-please-version


__version__ = _package_version()

__all__ = [
    "KsmManifestV1",
    "PolicyManifestV1",
    "SharingManifestV1",
    "VaultManifestV1",
    "__version__",
    "api",
    "shim",
]
