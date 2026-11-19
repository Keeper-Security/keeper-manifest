"""Shim discovery descriptor helpers."""

from __future__ import annotations

import json
import tomllib
from importlib import metadata
from pathlib import Path
from typing import Any

from keeper_manifest.shim._descriptor import build_descriptor


def _keeper_manifest_version() -> str:
    pyproject_path = Path(__file__).resolve().parents[2] / "pyproject.toml"
    if pyproject_path.exists():
        data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        return str(data["project"]["version"])
    try:
        return metadata.version("keeper-manifest")
    except metadata.PackageNotFoundError:
        from keeper_manifest import __version__

        return __version__


def shim_info(output_contract_version: str | None = None) -> dict[str, Any]:
    """Return the JSON-serializable shim discovery descriptor."""

    return build_descriptor(_keeper_manifest_version(), output_contract_version)


def shim_info_json(output_contract_version: str | None = None) -> str:
    """Return :func:`shim_info` as stable, sorted JSON text."""

    return json.dumps(shim_info(output_contract_version), indent=2, sort_keys=True) + "\n"
