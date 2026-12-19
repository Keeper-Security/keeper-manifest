"""MCP tool: km_plan - run keeper-manifest plan on a manifest file.

Read-only. Returns diff rows and change count.
All outputs are run through the MCP redact layer before leaving this boundary.
"""

from __future__ import annotations

import json
import subprocess  # noqa: F401 - retained as a patch point for integration tests
import sys
from typing import Any

from keeper_manifest_mcp_server.providers_gate import (
    _normalize_provider,
    _provider_error,
    _resolve_manifest_path,
    run_cli_bounded,
)
from keeper_manifest_mcp_server.redact import (
    extract_manifest_secrets,
    redact_text,
    scrub_text_with_secrets,
    scrub_value_with_secrets,
)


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

    secrets = extract_manifest_secrets(path)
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
        result = run_cli_bounded(cmd)
        changes: list[Any] = []
        summary: dict[str, Any] = {}
        manifest_name: str = ""
        try:
            raw_output = json.loads(result.stdout)
            if isinstance(raw_output, list):
                # Legacy: plan --json returned a bare list of changes
                changes = [scrub_value_with_secrets(row, secrets) for row in raw_output]
            elif isinstance(raw_output, dict):
                # Current: plan --json returns {manifest_name, summary, order, changes}
                raw_rows = raw_output.get("changes") or []
                changes = [
                    scrub_value_with_secrets(row, secrets)
                    for row in raw_rows
                    if isinstance(row, dict)
                ]
                summary = {
                    k: v
                    for k, v in raw_output.get("summary", {}).items()
                    if isinstance(k, str) and isinstance(v, (int, str))
                }
                manifest_name = str(raw_output.get("manifest_name", ""))
        except (json.JSONDecodeError, ValueError):
            pass

        return scrub_value_with_secrets(
            {
                "exit_code": result.returncode,
                "manifest_name": manifest_name,
                "summary": summary,
                "changes": changes,
                "stdout": scrub_text_with_secrets(result.stdout.strip(), secrets) if not changes else "",
                "stderr": scrub_text_with_secrets(result.stderr.strip(), secrets),
                "manifest_filename": path.name,
                "provider": provider,
                "redacted": True,
            },
            secrets,
        )
    except TimeoutError:
        return {"error": "plan timed out", "exit_code": -1, "changes": [], "redacted": True}
    except Exception as exc:
        return {
            "error": scrub_text_with_secrets(str(exc), secrets) if secrets else redact_text(str(exc)),
            "exit_code": -1,
            "changes": [],
            "redacted": True,
        }
