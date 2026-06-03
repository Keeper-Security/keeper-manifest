"""MCP tool: km_apply_dry — dry-run apply (NEVER mutates).

Read+propose only. Enforces assert_no_apply guard in addition to --dry-run flag.
All outputs are run through the MCP redact layer before leaving this boundary.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from keeper_manifest_mcp_server.redact import redact_text
from keeper_manifest_mcp_server.safety import assert_no_apply

_SAFE_PROVIDERS = {"mock"}
_LIVE_PROVIDERS = {"commander", "service"}
_LIVE_PROVIDER_TRUE_VALUES = {"1"}
_LIVE_PROVIDER_OPT_IN = "KEEPER_MANIFEST_MCP_ALLOW_LIVE_PROVIDERS"
_WORKSPACE_ROOT = "KEEPER_MANIFEST_WORKSPACE_ROOT"
_MANIFEST_SUFFIXES = {".yaml", ".yml", ".json", ".toml"}
_MAX_MANIFEST_BYTES = 1_048_576


def km_apply_dry(manifest_path: str, provider: str = "mock") -> dict[str, Any]:
    """Run keeper-manifest apply in dry-run mode. NEVER applies to live tenant.

    Always uses --dry-run flag. Always defaults to mock provider.
    Live providers ('commander' and 'service') require
    KEEPER_MANIFEST_MCP_ALLOW_LIVE_PROVIDERS=1.
    Includes explicit assert_no_apply() safety guard.

    proposed_changes and stderr are redacted before being returned so that
    credential values in plan output never leave this boundary.

    Args:
        manifest_path: Path to the YAML manifest.
        provider: Provider to use. Defaults to 'mock'; live providers require
                  KEEPER_MANIFEST_MCP_ALLOW_LIVE_PROVIDERS=1.

    Returns:
        dict with: applied=False, exit_code, proposed_changes, stderr. redacted=True.
    """
    assert_no_apply()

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
            "apply",
            str(path),
            "--dry-run",
        ]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        return {
            "applied": False,
            "exit_code": result.returncode,
            # Redact: dry-run output may include manifest field values
            "proposed_changes": redact_text(result.stdout.strip()),
            "stderr": redact_text(result.stderr.strip()),
            "manifest_filename": path.name,
            "provider": provider,
            "dry_run": True,
            "redacted": True,
        }
    except subprocess.TimeoutExpired:
        return {"applied": False, "error": "apply --dry-run timed out", "exit_code": -1, "redacted": True}
    except Exception as exc:
        return {"applied": False, "error": redact_text(str(exc)), "exit_code": -1, "redacted": True}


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
        return resolved, _path_error("File not found", exit_code=1, proposed_changes=[])
    if not resolved.is_file():
        return resolved, _path_error("manifest path is not a file")
    if resolved.stat().st_size > _MAX_MANIFEST_BYTES:
        return resolved, _path_error("manifest too large")
    return resolved, None


def _path_error(message: str, **extra: Any) -> dict[str, Any]:
    return {"applied": False, "error": message, "manifest_path": "[redacted]", "redacted": True, **extra}
