from __future__ import annotations

import hashlib
import importlib.metadata as importlib_metadata
import json
import logging
import sys
import tomllib
from pathlib import Path
from typing import Any

from keeper_manifest.core.path_guard import atomic_write_text
from keeper_manifest.core.resource_limits import ResourceLimitError
from scripts.sync.utils import (
    _ensure_sync_text_within_limit,
    _json_loads_sync,
    _read_sync_text,
)

_SCRIPT_REPO_ROOT = Path(__file__).resolve().parents[2]
PYPROJECT_PATH = _SCRIPT_REPO_ROOT / "pyproject.toml"

LOG = logging.getLogger("sync_upstream")


def _keepercommander_dependency(pyproject_path: Path = PYPROJECT_PATH) -> str:
    """Return the keepercommander dependency spec from ``pyproject.toml``."""
    data = tomllib.loads(_read_sync_text(pyproject_path, label="pyproject.toml"))
    deps = data.get("project", {}).get("dependencies", [])
    for dep in deps:
        if isinstance(dep, str) and dep.lower().startswith("keepercommander"):
            return dep
    raise RuntimeError("keepercommander dependency not found in pyproject.toml")


def _pinned_version_from_dependency(dep: str) -> str:
    """Best-effort lower-bound version from a PEP 508-ish dependency string."""
    import re

    match = re.search(r">=\s*([^,\s;<]+)", dep)
    if match:
        return match.group(1)
    match = re.search(r"==\s*([^,\s;<]+)", dep)
    if match:
        return match.group(1)
    return dep


def _installed_keepercommander_version() -> str | None:
    try:
        return importlib_metadata.version("keepercommander")
    except importlib_metadata.PackageNotFoundError:
        return None


def _local_keepercommander_changelog() -> str:
    """Read local package metadata only; never call PyPI/network."""
    try:
        dist = importlib_metadata.distribution("keepercommander")
    except importlib_metadata.PackageNotFoundError:
        return ""

    for file in dist.files or ():
        name = Path(str(file)).name.lower()
        if name.startswith(("changelog", "changes", "history")):
            try:
                text = dist.locate_file(file).read_text(encoding="utf-8")
                _ensure_sync_text_within_limit(text, label=f"package metadata {file}")
                return text
            except OSError:
                break
            except ResourceLimitError as exc:
                LOG.warning("package changelog skipped: %s", exc)
                return ""
    payload = dist.metadata.get_payload() or ""
    try:
        _ensure_sync_text_within_limit(payload, label="package metadata payload")
    except ResourceLimitError as exc:
        LOG.warning("package metadata payload skipped: %s", exc)
        return ""
    return payload


def build_local_baseline(pyproject_path: Path = PYPROJECT_PATH) -> dict[str, Any]:
    """Build the offline-safe keepercommander version/changelog baseline."""
    dep = _keepercommander_dependency(pyproject_path)
    changelog = _local_keepercommander_changelog()
    return {
        "keepercommander_spec": dep,
        "pinned_version": _pinned_version_from_dependency(dep),
        "installed_version": _installed_keepercommander_version(),
        "changelog_sha256": hashlib.sha256(changelog.encode("utf-8")).hexdigest(),
        "commands": [],
        "apis": [],
    }


def check_local_baseline(
    current: dict[str, Any], baseline: dict[str, Any]
) -> tuple[list[str], list[str]]:
    """Return ``(new_commands, changed_apis)`` against ``.sync_baseline``."""
    old_commands = {str(v) for v in baseline.get("commands", [])}
    new_commands = sorted(str(v) for v in current.get("commands", []) if str(v) not in old_commands)

    changed_apis: list[str] = []
    for key in (
        "keepercommander_spec",
        "pinned_version",
        "installed_version",
        "changelog_sha256",
    ):
        if baseline.get(key) != current.get(key):
            changed_apis.append(f"{key}: {baseline.get(key)!r} -> {current.get(key)!r}")
    return new_commands, changed_apis


def run_local_baseline_audit(*, baseline_path: Path, update: bool = False) -> int:
    """Compare installed keepercommander metadata against a local baseline.

    Creates the baseline on first run, optionally updates it when drift is
    accepted, prints machine-readable status lines, and returns 1 only when
    drift remains unresolved.
    """
    current = build_local_baseline()
    if not baseline_path.exists():
        atomic_write_text(
            baseline_path,
            json.dumps(current, indent=2, sort_keys=True) + "\n",
            mode=0o644,
        )
        new_commands: list[str] = []
        changed_apis: list[str] = []
    else:
        try:
            baseline = _json_loads_sync(
                _read_sync_text(baseline_path, label=".sync_baseline"),
                label=".sync_baseline",
            )
        except (json.JSONDecodeError, ResourceLimitError) as exc:
            print(f"invalid baseline at {baseline_path}: {exc}", file=sys.stderr)
            return 1
        new_commands, changed_apis = check_local_baseline(current, baseline)
        if update and (new_commands or changed_apis):
            atomic_write_text(
                baseline_path,
                json.dumps(current, indent=2, sort_keys=True) + "\n",
                mode=0o644,
            )
            new_commands = []
            changed_apis = []

    drift = bool(new_commands or changed_apis)
    print(f"NEW_COMMANDS: {json.dumps(new_commands)}")
    print(f"CHANGED_APIS: {json.dumps(changed_apis)}")
    print(f"DRIFT_DETECTED: {json.dumps(drift)}")
    return 1 if drift else 0
