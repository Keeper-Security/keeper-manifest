"""MCP tool: km_plan — run keeper-manifest plan on a manifest file.

Read-only. Returns diff rows and change count.
All outputs are run through the MCP redact layer before leaving this boundary.
"""

from __future__ import annotations

import json
import subprocess
import sys
from typing import Any

from keeper_manifest_mcp_server.providers_gate import (
    _TIMEOUT,
    _normalize_provider,
    _provider_error,
    _resolve_manifest_path,
)
from keeper_manifest_mcp_server.redact import redact, redact_text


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
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=_TIMEOUT, check=False)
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

