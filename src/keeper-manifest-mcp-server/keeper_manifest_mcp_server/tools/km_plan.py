"""MCP tool: km_plan - run keeper-manifest plan on a manifest file.

Read-only. Returns diff rows and change count.
All outputs are run through the MCP redact layer before leaving this boundary.
"""

from __future__ import annotations

import json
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
                    "exit_code": 2,
                    "manifest_name": "",
                    "summary": {},
                    "changes": [],
                    "error": message,
                    "stdout": "",
                    "stderr": message,
                    "manifest_filename": staged.source_name,
                    "provider": provider,
                    "redacted": True,
                }
            if not extraction.parsed_ok:
                message = format_malformed_manifest_message(extraction)
                return {
                    "exit_code": 2,
                    "manifest_name": "",
                    "summary": {},
                    "changes": [],
                    "error": message,
                    "stdout": "",
                    "stderr": message,
                    "manifest_filename": staged.source_name,
                    "provider": provider,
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
                "plan",
                str(staged.snapshot_path),
                "--json",
            ]
            result = run_cli_bounded(cmd)
            raw_stdout = scrub_snapshot_path(result.stdout, staged.snapshot_dir, staged.source_name)
            raw_stderr = scrub_snapshot_path(result.stderr, staged.snapshot_dir, staged.source_name)
            changes: list[Any] = []
            summary: dict[str, Any] = {}
            manifest_name: str = ""
            try:
                raw_output = json.loads(raw_stdout)
                if isinstance(raw_output, list):
                    # Legacy: plan --json returned a bare list of changes
                    changes = [scrub_value_with_secrets(row, secrets) for row in raw_output]
                elif isinstance(raw_output, dict):
                    # Current: plan --json returns {manifest_name, summary, order, changes}
                    raw_rows = raw_output.get("changes") or []
                    changes = [scrub_value_with_secrets(row, secrets) for row in raw_rows if isinstance(row, dict)]
                    summary = {
                        k: v
                        for k, v in raw_output.get("summary", {}).items()
                        if isinstance(k, str) and isinstance(v, (int, str))
                    }
                    manifest_name = scrub_snapshot_path(
                        str(raw_output.get("manifest_name", "")),
                        staged.snapshot_dir,
                        staged.source_name,
                    )
            except (json.JSONDecodeError, ValueError):
                pass

            return scrub_value_with_secrets(
                {
                    "exit_code": result.returncode,
                    "manifest_name": manifest_name,
                    "summary": summary,
                    "changes": changes,
                    "stdout": scrub_text_with_secrets(raw_stdout.strip(), secrets) if not changes else "",
                    "stderr": scrub_text_with_secrets(raw_stderr.strip(), secrets),
                    "manifest_filename": staged.source_name,
                    "provider": provider,
                    "redacted": True,
                },
                secrets,
            )
    except ValueError as exc:
        if is_untrusted_parse_error(exc):
            message = format_malformed_manifest_error(exc)
            return {
                "exit_code": 2,
                "error": message,
                "stdout": "",
                "stderr": message,
                "changes": [],
                "manifest_path": "[redacted]",
                "redacted": True,
            }
        if extraction is not None and not extraction.parsed_ok:
            message = format_malformed_manifest_message(extraction)
            return {
                "exit_code": 2,
                "error": message,
                "stdout": "",
                "stderr": message,
                "changes": [],
                "manifest_path": "[redacted]",
                "redacted": True,
            }
        return {
            "error": str(exc),
            "manifest_path": "[redacted]",
            "redacted": True,
        }
    except TimeoutError:
        return {"error": "plan timed out", "exit_code": -1, "changes": [], "redacted": True}
    except Exception as exc:
        if is_untrusted_parse_error(exc):
            error_msg = format_malformed_manifest_error(exc)
        elif extraction is None or not extraction.parsed_ok:
            error_msg = (
                format_malformed_manifest_message(extraction) if extraction is not None else "plan execution failed"
            )
        else:
            error_msg = scrub_text_with_secrets(str(exc), extraction.secrets)
        return {
            "error": error_msg,
            "exit_code": -1,
            "changes": [],
            "redacted": True,
        }
