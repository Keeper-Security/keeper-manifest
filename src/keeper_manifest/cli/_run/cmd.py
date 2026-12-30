"""`keeper-manifest run` Click command.

Thin CLI adapter over ``keeper_manifest.core.agent_broker.run_agent_identity``.
All business logic lives in the broker; this module only handles argument
parsing, error formatting, and the dry-run print path.

Note: the agent broker is intentionally bundled with keeper-manifest, not
published as a standalone package. The credential injection (ksm:// refs →
subprocess env) is the differentiating feature; without Keeper it offers
nothing generic process wrappers don't.
"""

from __future__ import annotations

import sys
from pathlib import Path

import click

from keeper_manifest.cli._run.audit import AuditSinkError
from keeper_manifest.core.agent_broker import BrokerOptions, run_agent_identity
from keeper_manifest.core.errors import CapabilityError, ManifestError
from keeper_manifest.core.redact import redact_command_output


@click.command("run")
@click.option(
    "--identity",
    "identity_id",
    required=True,
    help="ID (name) of the ai-token.v1 token to resolve.",
)
@click.option(
    "--manifest",
    "manifest_path",
    default=None,
    type=click.Path(exists=True, path_type=Path),
    help="Explicit path to the ai-token.v1 manifest YAML/JSON file.",
)
@click.option(
    "--max-seconds",
    "max_seconds",
    default=None,
    type=click.IntRange(min=1),
    help="Override the manifest ttl_seconds cap (must be >= 1 and <= manifest value).",
)
@click.option(
    "--dry-run",
    "dry_run",
    is_flag=True,
    default=False,
    help=(
        "Print resolved identity, scope, expiry, and child command "
        "without acquiring credentials or executing the child process."
    ),
)
@click.option(
    "--audit-sink",
    "audit_sink",
    default=None,
    help=(
        "Destination for the pre-exec audit record. "
        "Omit for stderr. Use a file path or http(s):// URL."
    ),
)
@click.argument("child_argv", nargs=-1, required=True)
def run_cmd(
    identity_id: str,
    manifest_path: Path | None,
    max_seconds: int | None,
    dry_run: bool,
    audit_sink: str | None,
    child_argv: tuple[str, ...],
) -> None:
    """Resolve an ai-token.v1 agent identity and run a command with it.

    \b
    Examples:
      keeper-manifest run --identity ci-bot -- npm test
      keeper-manifest run --identity codex-agent --dry-run -- python train.py
      keeper-manifest run --identity ci-bot --audit-sink /var/log/keeper-manifest-audit.jsonl -- make build
    """
    opts = BrokerOptions(
        identity_id=identity_id,
        manifest_path=manifest_path,
        max_seconds=max_seconds,
        dry_run=dry_run,
        audit_sink=audit_sink,
        child_argv=list(child_argv),
    )
    acquired_secrets: list[str] = []
    try:
        run_agent_identity(opts, _on_secrets_acquired=acquired_secrets.extend)
    except AuditSinkError as exc:
        from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

        safe_msg = redact_command_output(opts.child_argv, str(exc), extra_secrets=acquired_secrets)
        km_output.emit_err(f"error: {safe_msg}")
        sys.exit(5)
    except (CapabilityError, ManifestError) as exc:
        from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

        safe_msg = redact_command_output(opts.child_argv, str(exc), extra_secrets=acquired_secrets)
        km_output.emit_err(f"error: {safe_msg}")
        sys.exit(2)
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001
        from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

        safe_msg = redact_command_output(opts.child_argv, str(exc), extra_secrets=acquired_secrets)
        km_output.emit_err(f"error: unexpected failure: {safe_msg}")
        sys.exit(2)
