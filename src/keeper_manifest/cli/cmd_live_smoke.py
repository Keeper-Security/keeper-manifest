"""Live-tenant smoke proof command."""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import click

EXIT_OK = 0
EXIT_GENERIC = 1


@click.command("live-smoke")
@click.option(
    "--ksm-record-uid",
    required=True,
    envvar="KEEPER_LIVE_KSM_RECORD_UID",
    help="UID of the Keeper record holding the KSM bootstrap config",
)
@click.option(
    "--ksm-config",
    type=click.Path(path_type=Path),
    envvar="KEEPER_LIVE_KSM_CONFIG",
    help=(
        "Output path for the KSM config file produced by phase_bootstrap. "
        "If omitted, defaults to <workdir>/ksm.config. NOT a substitute for "
        "--ksm-record-uid (which is required and identifies the bootstrap record)."
    ),
)
@click.option(
    "--manifest",
    "manifest_path",
    required=True,
    type=click.Path(exists=True, path_type=Path),
    help="Smoke manifest to apply + diff",
)
@click.option(
    "--workdir",
    type=click.Path(path_type=Path),
    default=Path("./.live-smoke"),
    show_default=True,
    help="Working directory for transcripts + per-run artefacts",
)
@click.option(
    "--evidence-out",
    type=click.Path(path_type=Path),
    required=True,
    help="Where to write the sanitized proof transcript JSON",
)
@click.option(
    "--schema-family",
    required=True,
    help="Schema family being proven (e.g. pam-environment, keeper-vault)",
)
@click.option(
    "--schema-version",
    default="v1",
    show_default=True,
    help="Schema version being proven",
)
@click.option(
    "--commander-pin",
    default=None,
    help="Commander pin SHA; defaults to reading .commander-pin",
)
@click.pass_context
def live_smoke(
    ctx: click.Context,
    ksm_record_uid: str,
    ksm_config: Path | None,
    manifest_path: Path,
    workdir: Path,
    evidence_out: Path,
    schema_family: str,
    schema_version: str,
    commander_pin: str | None,
) -> None:
    """Run the live-tenant smoke loop and write a sanitized proof transcript."""
    from keeper_manifest.cli._live.runbook import iter_default_phases, make_workdir_cleanup
    from keeper_manifest.cli._live.transcript import Transcript, secret_leak_check

    if commander_pin is None:
        pin_path = Path(__file__).resolve().parents[2] / ".commander-pin"
        commander_pin = pin_path.read_text().strip() if pin_path.exists() else "unknown"

    workdir.mkdir(parents=True, exist_ok=True)
    empty = workdir / "_smoke_empty.yml"
    if not empty.exists():
        empty.write_text('version: "1"\nname: _smoke_placeholder\nschema: pam-environment.v1\n')

    ksm_app_name = (
        "keeper-manifest-live-" + hashlib.sha256(str(workdir).encode("utf-8")).hexdigest()[:20]
    )[:64]
    cleanup_fn = make_workdir_cleanup(workdir=workdir, ksm_app_name=ksm_app_name)

    transcript = Transcript(
        schema_family=schema_family,
        schema_version=schema_version,
        commander_pin=commander_pin,
    )
    for phase in iter_default_phases(
        ksm_record_uid=ksm_record_uid,
        ksm_config_path=ksm_config,
        manifest_path=manifest_path,
        workdir=workdir,
        cleanup_callable=cleanup_fn,
    ):
        transcript.add_phase(phase)
        click.echo(f"[live-smoke] {phase.name}: {phase.status} ({phase.elapsed_ms}ms)")

    transcript.finalize()
    # Run the leak check against the in-memory serialized transcript BEFORE
    # anything touches disk - a detected leak must never be written out,
    # even transiently.
    serialized = transcript.to_json()
    leaks = secret_leak_check(
        serialized,
        env_keys=("KEEPER_CONFIG", "KEEPER_LIVE_KSM_CONFIG", "KEEPER_LOGIN_TOKEN"),
    )
    if leaks:
        click.echo(
            f"live-smoke: SECRET LEAK DETECTED - refusing to write evidence file. warnings={leaks}",
            err=True,
        )
        sys.exit(EXIT_GENERIC)
    written_path = transcript.write(evidence_out)
    click.echo(f"[live-smoke] transcript: {written_path}")
    summary = transcript.summary()
    if summary["failed"] > 0:
        sys.exit(EXIT_GENERIC)
    sys.exit(EXIT_OK)
