"""CLI output and redacted stderr helpers."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import click

from keeper_manifest.core.boundaries import output as km_output
from keeper_manifest.core.errors import ManifestError
from keeper_manifest.core.redact import redact, redact_lines


def _format_capability_error(exc: ManifestError) -> str:
    """Return a redacted operator-facing CapabilityError message."""
    reason = str(redact(str(exc.reason or "")))
    next_action = str(redact(str(exc.next_action or "")))
    parts: list[str] = []
    if exc.resource_type:
        parts.append(str(exc.resource_type))
    if exc.uid_ref:
        parts.append(f"uid_ref={exc.uid_ref}")
    if exc.live_identifier:
        parts.append(f"live={exc.live_identifier}")
    header = "[" + " ".join(parts) + "] " if parts else ""
    tail = f" Next: {next_action}" if next_action else ""
    return f"{header}{reason}.{tail}"


def _capability_context_lines(exc: ManifestError) -> list[str]:
    """Return redacted context lines for stderr rendering."""
    context = exc.context or {}
    if not isinstance(context, dict):
        return list(redact_lines([f"  {context}"]))
    redacted_context = redact(context)
    raw_lines = [f"  {key}: {value}" for key, value in redacted_context.items()]
    return list(redact_lines(raw_lines))


def _echo_capability_error(prefix: str, exc: ManifestError) -> None:
    """Print a CapabilityError without leaking secret-bearing reason/context data."""
    km_output.emit_err(f"{prefix}: {_format_capability_error(exc)}")
    for line in _capability_context_lines(exc):
        km_output.emit_err(line)


def _emit_credential_leakage_warning(
    manifest_path: Path,
    *,
    sealed: bool,
    findings: list[Any],
) -> None:
    if sealed:
        click.echo(
            km_output.safe_text(
                f"\n\u26a0\ufe0f  SEALED MANIFEST - {manifest_path.name} contains "
                f"{len(findings)} plain-text credential value(s).\n"
                "   This file is a one-shot seed. NEVER commit it to git.\n"
                "   Apply once, then delete or encrypt at rest (e.g. SOPS/age).\n",
                mode="terminal",
                allow_newlines=True,
            ),
            err=True,
        )
        return
    click.echo(
        km_output.safe_text(
            f"\n\u26a0\ufe0f  SECURITY WARNING - {manifest_path.name} contains "
            f"{len(findings)} plain-text credential value(s):\n",
            mode="terminal",
            allow_newlines=True,
        ),
        err=True,
    )
    for f in findings[:5]:
        km_output.emit_err(f"   \u2022 {f.path}  [{f.field_type}]")
    if len(findings) > 5:
        km_output.emit_err(f"   \u2026 and {len(findings) - 5} more.")
    click.echo(
        "\n   Preferred patterns:\n"
        "   \u2022 Rotated users  → omit 'password' (rotation sets it on first run)\n"
        "   \u2022 Non-rotated    → add 'generate: true' (provider auto-generates)\n"
        "   \u2022 Bulk seed      → add 'sealed: true' at manifest top + "
        "apply with --ack-sealed\n"
        "   \u2022 Snapshot flow  → keeper-manifest export --split-sealed\n",
        err=True,
    )


def _emit_sealed_manifest_ack_required() -> None:
    click.echo(
        "\nERROR: This is a sealed manifest (contains plain-text credentials).\n"
        "Re-run with --ack-sealed to confirm you understand the security implications:\n"
        "  1. This file must NOT be committed to git.\n"
        "  2. Delete or encrypt it after apply.\n"
        "  3. All future manifests must reference these records by uid_ref only.\n",
        err=True,
    )
