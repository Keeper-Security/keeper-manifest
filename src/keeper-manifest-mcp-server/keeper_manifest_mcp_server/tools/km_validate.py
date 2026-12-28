"""MCP tool: km_validate - run keeper-manifest validate on a manifest file.

Read-only. Returns schema check result + Pydantic model parse result.
All outputs are run through the MCP redact layer before leaving this boundary.
"""

from __future__ import annotations

import subprocess  # noqa: F401 - retained as a patch point for integration tests
import sys
from typing import Any

from keeper_manifest_mcp_server.paths import scrub_snapshot_path, stage_safe_manifest_snapshot
from keeper_manifest_mcp_server.providers_gate import run_cli_bounded
from keeper_manifest_mcp_server.redact import (
    SecretExtractionResult,
    extract_manifest_secrets_checked,
    format_malformed_manifest_error,
    format_malformed_manifest_message,
    is_untrusted_parse_error,
    scrub_text_with_secrets,
    scrub_value_with_secrets,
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
                    "valid": False,
                    "exit_code": 2,
                    "error": message,
                    "stdout": "",
                    "stderr": message,
                    "manifest_filename": staged.source_name,
                    "redacted": True,
                }
            if not extraction.parsed_ok:
                message = format_malformed_manifest_message(extraction)
                return {
                    "valid": False,
                    "exit_code": 2,
                    "error": message,
                    "stdout": "",
                    "stderr": message,
                    "manifest_filename": staged.source_name,
                    "redacted": True,
                }
            secrets = extraction.secrets
            result = run_cli_bounded(
                [
                    sys.executable,
                    "-P",
                    "-m",
                    "keeper_manifest.cli",
                    "--provider",
                    "mock",
                    "validate",
                    str(staged.snapshot_path),
                ]
            )
            raw_stdout = scrub_snapshot_path(result.stdout, staged.snapshot_dir, staged.source_name)
            raw_stderr = scrub_snapshot_path(result.stderr, staged.snapshot_dir, staged.source_name)
            scrubbed: dict[str, Any] = scrub_value_with_secrets(
                {
                    "valid": result.returncode == 0,
                    "exit_code": result.returncode,
                    "stdout": scrub_text_with_secrets(raw_stdout.strip(), secrets),
                    "stderr": scrub_text_with_secrets(raw_stderr.strip(), secrets),
                    "manifest_filename": staged.source_name,
                    "redacted": True,
                },
                secrets,
            )
            return scrubbed
    except ValueError as exc:
        if is_untrusted_parse_error(exc):
            message = format_malformed_manifest_error(exc)
            return {
                "valid": False,
                "error": message,
                "stdout": "",
                "stderr": message,
                "exit_code": 2,
                "redacted": True,
            }
        if extraction is not None and not extraction.parsed_ok:
            message = format_malformed_manifest_message(extraction)
            return {
                "valid": False,
                "error": message,
                "stdout": "",
                "stderr": message,
                "exit_code": 2,
                "redacted": True,
            }
        return {"valid": False, "error": str(exc), "exit_code": 1, "redacted": True}
    except TimeoutError:
        return {"valid": False, "error": "validate timed out", "exit_code": -1, "redacted": True}
    except Exception as exc:
        if is_untrusted_parse_error(exc):
            error_msg = format_malformed_manifest_error(exc)
        elif extraction is None or not extraction.parsed_ok:
            error_msg = (
                format_malformed_manifest_message(extraction) if extraction is not None else "validate execution failed"
            )
        else:
            error_msg = scrub_text_with_secrets(str(exc), extraction.secrets)
        return {
            "valid": False,
            "error": error_msg,
            "exit_code": -1,
            "redacted": True,
        }
