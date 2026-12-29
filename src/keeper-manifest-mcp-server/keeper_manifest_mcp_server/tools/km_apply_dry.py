"""MCP tool: km_apply_dry - dry-run apply (NEVER mutates).

Read+propose only. Enforces assert_no_apply guard in addition to --dry-run flag.
All outputs are run through the MCP redact layer before leaving this boundary.
"""

from __future__ import annotations

import subprocess  # noqa: F401 - retained as a patch point for integration tests
import sys
from typing import Any

from keeper_manifest_mcp_server.paths import scrub_snapshot_path, stage_safe_manifest_snapshot
from keeper_manifest_mcp_server.providers_gate import (
    _normalize_provider,
    _provider_error,
    run_cli_bounded,
)
from keeper_manifest_mcp_server.redact import (
    SecretExtractionResult,
    extract_manifest_secrets_checked,
    format_malformed_manifest_error,
    format_malformed_manifest_message,
    is_untrusted_parse_error,
    scrub_text_with_secrets,
    scrub_value_with_secrets,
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

    extraction: SecretExtractionResult | None = None
    try:
        with stage_safe_manifest_snapshot(manifest_path) as staged:
            try:
                extraction = extract_manifest_secrets_checked(staged.text, suffix=staged.snapshot_path.suffix)
            except Exception as exc:
                extraction = SecretExtractionResult(parsed_ok=False)
                message = (
                    format_malformed_manifest_error(exc)
                    if is_untrusted_parse_error(exc)
                    else format_malformed_manifest_message(extraction)
                )
                return {
                    "applied": False,
                    "exit_code": 2,
                    "error": message,
                    "proposed_changes": "",
                    "stderr": message,
                    "manifest_filename": staged.source_name,
                    "provider": provider,
                    "dry_run": True,
                    "redacted": True,
                }
            if not extraction.parsed_ok:
                message = format_malformed_manifest_message(extraction)
                return {
                    "applied": False,
                    "exit_code": 2,
                    "error": message,
                    "proposed_changes": "",
                    "stderr": message,
                    "manifest_filename": staged.source_name,
                    "provider": provider,
                    "dry_run": True,
                    "redacted": True,
                }
            secrets = extraction.secrets
            cmd = [
                sys.executable,
                "-P",
                "-m",
                "keeper_manifest.cli",
                "--provider",
                provider,
                "apply",
                str(staged.snapshot_path),
                "--dry-run",
                "--json",
            ]
            result = run_cli_bounded(cmd)
            raw_stdout = scrub_snapshot_path(result.stdout, staged.snapshot_dir, staged.source_name)
            raw_stderr = scrub_snapshot_path(result.stderr, staged.snapshot_dir, staged.source_name)
            scrubbed: dict[str, Any] = scrub_value_with_secrets(
                {
                    "applied": False,
                    "exit_code": result.returncode,
                    # Redact: dry-run output may include manifest field values
                    "proposed_changes": scrub_text_with_secrets(raw_stdout.strip(), secrets),
                    "stderr": scrub_text_with_secrets(raw_stderr.strip(), secrets),
                    "manifest_filename": staged.source_name,
                    "provider": provider,
                    "dry_run": True,
                    "redacted": True,
                },
                secrets,
            )
            return scrubbed
    except ValueError as exc:
        if is_untrusted_parse_error(exc):
            message = format_malformed_manifest_error(exc)
            return {
                "applied": False,
                "exit_code": 2,
                "error": message,
                "proposed_changes": "",
                "stderr": message,
                "manifest_path": "[redacted]",
                "dry_run": True,
                "redacted": True,
            }
        if extraction is not None and not extraction.parsed_ok:
            message = format_malformed_manifest_message(extraction)
            return {
                "applied": False,
                "exit_code": 2,
                "error": message,
                "proposed_changes": "",
                "stderr": message,
                "manifest_path": "[redacted]",
                "dry_run": True,
                "redacted": True,
            }
        return {
            "error": str(exc),
            "manifest_path": "[redacted]",
            "redacted": True,
        }
    except TimeoutError:
        return {"applied": False, "error": "apply --dry-run timed out", "exit_code": -1, "redacted": True}
    except Exception as exc:
        if is_untrusted_parse_error(exc):
            error_msg = format_malformed_manifest_error(exc)
        elif extraction is None or not extraction.parsed_ok:
            error_msg = (
                format_malformed_manifest_message(extraction)
                if extraction is not None
                else "apply --dry-run execution failed"
            )
        else:
            error_msg = scrub_text_with_secrets(str(exc), extraction.secrets)
        return {
            "applied": False,
            "error": error_msg,
            "exit_code": -1,
            "redacted": True,
        }
