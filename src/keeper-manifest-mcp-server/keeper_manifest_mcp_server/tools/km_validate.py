"""MCP tool: km_validate - run keeper-manifest validate on a manifest file.

Read-only. Returns schema check result + Pydantic model parse result.
All outputs are run through the MCP redact layer before leaving this boundary.
"""

from __future__ import annotations

import subprocess  # noqa: F401 - retained as a patch point for integration tests
import sys
from typing import Any

from keeper_manifest_mcp_server.paths import resolve_safe_manifest_path
from keeper_manifest_mcp_server.providers_gate import run_cli_bounded
from keeper_manifest_mcp_server.redact import (
    extract_manifest_secrets,
    redact_text,
    scrub_text_with_secrets,
)


def km_validate(manifest_path: str) -> dict[str, Any]:
    """Validate a keeper-manifest YAML file.

    Runs `keeper-manifest --provider mock validate <path>` and returns a structured result.
    Never mutates. Read-only.

    stdout/stderr are redacted before being returned so that credential values
    echoed in validation error messages never leave this boundary.

    Args:
        manifest_path: Absolute or relative path to the YAML manifest.

    Returns:
        dict with: valid (bool), family (str if detected), errors (list),
                   exit_code (int). All text fields are redacted. redacted=True.
    """
    try:
        path = resolve_safe_manifest_path(manifest_path)
    except ValueError as exc:
        return {"valid": False, "error": str(exc), "exit_code": 1, "redacted": True}

    secrets = extract_manifest_secrets(path)
    try:
        result = run_cli_bounded(
            [
                sys.executable,
                "-P",
                "-m",
                "keeper_manifest.cli",
                "--provider",
                "mock",
                "validate",
                str(path),
            ]
        )
        return {
            "valid": result.returncode == 0,
            "exit_code": result.returncode,
            "stdout": scrub_text_with_secrets(result.stdout.strip(), secrets),
            "stderr": scrub_text_with_secrets(result.stderr.strip(), secrets),
            "manifest_filename": path.name,
            "redacted": True,
        }
    except TimeoutError:
        return {"valid": False, "error": "validate timed out", "exit_code": -1, "redacted": True}
    except Exception as exc:
        return {
            "valid": False,
            "error": scrub_text_with_secrets(str(exc), secrets) if secrets else redact_text(str(exc)),
            "exit_code": -1,
            "redacted": True,
        }
