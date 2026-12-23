"""MCP tool: km_apply_dry - dry-run apply (NEVER mutates).

Read+propose only. Enforces assert_no_apply guard in addition to --dry-run flag.
All outputs are run through the MCP redact layer before leaving this boundary.
"""

from __future__ import annotations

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
)
from keeper_manifest_mcp_server.safety import assert_no_apply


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

    secrets = extract_manifest_secrets(path)
    try:
        cmd = [
            sys.executable,
            "-P",
            "-m",
            "keeper_manifest.cli",
            "--provider",
            provider,
            "apply",
            str(path),
            "--dry-run",
            "--json",
        ]
        result = run_cli_bounded(cmd)
        return {
            "applied": False,
            "exit_code": result.returncode,
            # Redact: dry-run output may include manifest field values
            "proposed_changes": scrub_text_with_secrets(result.stdout.strip(), secrets),
            "stderr": scrub_text_with_secrets(result.stderr.strip(), secrets),
            "manifest_filename": path.name,
            "provider": provider,
            "dry_run": True,
            "redacted": True,
        }
    except TimeoutError:
        return {"applied": False, "error": "apply --dry-run timed out", "exit_code": -1, "redacted": True}
    except Exception as exc:
        return {
            "applied": False,
            "error": scrub_text_with_secrets(str(exc), secrets) if secrets else redact_text(str(exc)),
            "exit_code": -1,
            "redacted": True,
        }
