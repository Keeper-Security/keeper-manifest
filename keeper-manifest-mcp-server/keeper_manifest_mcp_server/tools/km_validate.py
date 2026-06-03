"""MCP tool: km_validate — run keeper-manifest validate on a manifest file.

Read-only. Returns schema check result + Pydantic model parse result.
All outputs are run through the MCP redact layer before leaving this boundary.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any

from keeper_manifest_mcp_server.redact import redact_text


def km_validate(manifest_path: str) -> dict[str, Any]:
    """Validate a keeper-manifest YAML file.

    Runs `keeper-manifest validate <path>` and returns a structured result.
    Never mutates. Read-only.

    stdout/stderr are redacted before being returned so that credential values
    echoed in validation error messages never leave this boundary.

    Args:
        manifest_path: Absolute or relative path to the YAML manifest.

    Returns:
        dict with: valid (bool), family (str if detected), errors (list),
                   exit_code (int). All text fields are redacted. redacted=True.
    """
    path = Path(manifest_path)
    if not path.exists():
        return {"valid": False, "error": f"File not found: {manifest_path}", "exit_code": 1, "redacted": True}

    try:
        result = subprocess.run(
            [sys.executable, "-m", "keeper_manifest.cli", "validate", str(path)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        return {
            "valid": result.returncode == 0,
            "exit_code": result.returncode,
            # Redact stdout/stderr: validation error messages may echo manifest content
            "stdout": redact_text(result.stdout.strip()),
            "stderr": redact_text(result.stderr.strip()),
            "manifest_path": manifest_path,
            "redacted": True,
        }
    except subprocess.TimeoutExpired:
        return {"valid": False, "error": "validate timed out", "exit_code": -1, "redacted": True}
    except Exception as exc:
        return {"valid": False, "error": redact_text(str(exc)), "exit_code": -1, "redacted": True}
