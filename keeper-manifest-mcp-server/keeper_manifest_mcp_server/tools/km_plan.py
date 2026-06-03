"""MCP tool: km_plan — run keeper-manifest plan on a manifest file.

Read-only. Returns diff rows and change count.
All outputs are run through the MCP redact layer before leaving this boundary.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from keeper_manifest_mcp_server.redact import redact, redact_text

_SAFE_PROVIDERS = {"mock"}
_LIVE_PROVIDERS = {"commander", "service"}
_LIVE_PROVIDER_TRUE_VALUES = {"1"}
_LIVE_PROVIDER_OPT_IN = "KEEPER_MANIFEST_MCP_ALLOW_LIVE_PROVIDERS"
_WORKSPACE_ROOT = "KEEPER_MANIFEST_WORKSPACE_ROOT"
_MANIFEST_SUFFIXES = {".yaml", ".yml", ".json", ".toml"}
_MAX_MANIFEST_BYTES = 1_048_576


def km_plan(manifest_path: str, provider: str = "mock") -> dict[str, Any]:
    """Run the keeper-manifest plan verb against a manifest file.

    Uses mock provider by default (offline, no live tenant traffic).
    Live providers ('commander' and 'service') require
    KEEPER_MANIFEST_MCP_ALLOW_LIVE_PROVIDERS=1.

    All stdout/stderr and parsed change rows are redacted before being returned
    so that credential values in manifest field values never leave this boundary.

    Args:
        manifest_path: Path to the YAML manifest.
        provider: Provider to use. Defaults to 'mock'; live providers require
                  KEEPER_MANIFEST_MCP_ALLOW_LIVE_PROVIDERS=1.

    Returns:
        dict with: exit_code, changes (list of rows if --json), stdout, stderr.
        All values are redacted. redacted=True is always set.
    """
    provider = _normalize_provider(provider)
    provider_error = _provider_error(provider)
    if provider_error:
        return provider_error

    path, path_error = _resolve_manifest_path(manifest_path)
    if path_error:
        return path_error

    try:
        cmd = [
            sys.executable,
            "-m",
            "keeper_manifest.cli",
            "--provider",
            provider,
            "plan",
            str(path),
            "--json",
        ]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        changes: list[Any] = []
        summary: dict[str, Any] = {}
        manifest_name: str = ""
        try:
            raw_output = json.loads(result.stdout)
            if isinstance(raw_output, list):
                # Legacy: plan --json returned a bare list of changes
                changes = [redact(row) for row in raw_output]
            elif isinstance(raw_output, dict):
                # Current: plan --json returns {manifest_name, summary, order, changes}
                raw_rows = raw_output.get("changes") or []
                changes = [redact(row) for row in raw_rows if isinstance(row, dict)]
                summary = {
                    k: v
                    for k, v in raw_output.get("summary", {}).items()
                    if isinstance(k, str) and isinstance(v, (int, str))
                }
                manifest_name = str(raw_output.get("manifest_name", ""))
        except (json.JSONDecodeError, ValueError):
            pass

        return redact(
            {
                "exit_code": result.returncode,
                "manifest_name": manifest_name,
                "summary": summary,
                "changes": changes,
                "stdout": redact_text(result.stdout.strip()) if not changes else "",
                "stderr": redact_text(result.stderr.strip()),
                "manifest_filename": path.name,
                "provider": provider,
                "redacted": True,
            }
        )
    except subprocess.TimeoutExpired:
        return {"error": "plan timed out", "exit_code": -1, "changes": [], "redacted": True}
    except Exception as exc:
        return {"error": redact_text(str(exc)), "exit_code": -1, "changes": [], "redacted": True}


def _normalize_provider(provider: str | None) -> str:
    return (provider or "mock").strip() or "mock"


def _allowed_providers() -> set[str]:
    allowed = set(_SAFE_PROVIDERS)
    if os.environ.get(_LIVE_PROVIDER_OPT_IN, "").strip().lower() in _LIVE_PROVIDER_TRUE_VALUES:
        allowed.update(_LIVE_PROVIDERS)
    return allowed


def _provider_error(provider: str) -> dict[str, str] | None:
    if provider in _allowed_providers():
        return None
    return {"error": (f"provider '{provider}' not allowed; set {_LIVE_PROVIDER_OPT_IN}=1 to enable live providers")}


def _resolve_manifest_path(manifest_path: str) -> tuple[Path, dict[str, Any] | None]:
    raw_path = Path(manifest_path)
    try:
        resolved = raw_path.resolve()
    except (OSError, RuntimeError):
        return raw_path, _path_error("invalid manifest path")

    workspace_root = os.environ.get(_WORKSPACE_ROOT)
    if workspace_root:
        workspace = Path(workspace_root).resolve()
        try:
            resolved.relative_to(workspace)
        except ValueError:
            return resolved, _path_error("path outside workspace root")

    if raw_path.is_symlink():
        return resolved, _path_error("symlink manifest path not allowed")
    if resolved.suffix.lower() not in _MANIFEST_SUFFIXES:
        return resolved, _path_error("unsupported manifest suffix")
    if not resolved.exists():
        return resolved, _path_error("File not found", exit_code=1, changes=[])
    if not resolved.is_file():
        return resolved, _path_error("manifest path is not a file")
    if resolved.stat().st_size > _MAX_MANIFEST_BYTES:
        return resolved, _path_error("manifest too large")
    return resolved, None


def _path_error(message: str, **extra: Any) -> dict[str, Any]:
    return {"error": message, "manifest_path": "[redacted]", "redacted": True, **extra}
