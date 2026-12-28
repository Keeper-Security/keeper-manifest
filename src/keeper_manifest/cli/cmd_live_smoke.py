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
    from keeper_manifest.core.path_guard import atomic_write_text, is_symlink_or_junction
    from keeper_manifest.core.resource_limits import ResourceLimitError, read_text_limited

    if commander_pin is None:
        pin_path = Path(__file__).resolve().parents[3] / ".commander-pin"
        if pin_path.exists():
            try:
                commander_pin = read_text_limited(
                    pin_path,
                    max_bytes=4096,
                    label=".commander-pin",
                    limit_name="COMMANDER_PIN_MAX_BYTES",
                ).strip()
            except ResourceLimitError as exc:
                from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

                km_output.emit_err(f"live-smoke: cannot read .commander-pin: {exc}")
                sys.exit(EXIT_GENERIC)
        else:
            commander_pin = "unknown"

    from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

    if is_symlink_or_junction(workdir):
        km_output.emit_err(f"live-smoke: refusing symlinked workdir: {workdir}")
        sys.exit(EXIT_GENERIC)
    from keeper_manifest.core.boundaries import fs as km_fs  # noqa: PLC0415

    with km_fs.OperatorOutputRoot(workdir, label="live-smoke workdir"):
        pass
    empty = workdir / "_smoke_empty.yml"
    if is_symlink_or_junction(empty):
        km_output.emit_err(f"live-smoke: refusing symlinked placeholder: {empty}")
        sys.exit(EXIT_GENERIC)
    if not empty.exists():
        atomic_write_text(
            empty,
            'version: "1"\nname: _smoke_placeholder\nschema: pam-environment.v1\n',
            mode=0o600,
        )

    ksm_app_name = (
        "keeper-manifest-live-" + hashlib.sha256(str(workdir).encode("utf-8")).hexdigest()[:20]
    )[:64]
    cleanup_fn = make_workdir_cleanup(workdir=workdir, ksm_app_name=ksm_app_name)

    transcript = Transcript(
        schema_family=schema_family,
        schema_version=schema_version,
        commander_pin=commander_pin,
    )
    ctx_obj = ctx.obj if isinstance(ctx.obj, dict) else {}
    provider = str(ctx_obj.get("provider") or "mock")
    raw_folder_uid = ctx_obj.get("folder_uid")
    folder_uid = str(raw_folder_uid) if raw_folder_uid is not None else None
    raw_ksm_creds_uid = ctx_obj.get("ksm_creds_record_uid")
    ksm_creds_record_uid = str(raw_ksm_creds_uid) if raw_ksm_creds_uid is not None else None

    for phase in iter_default_phases(
        ksm_record_uid=ksm_record_uid,
        ksm_config_path=ksm_config,
        manifest_path=manifest_path,
        workdir=workdir,
        cleanup_callable=cleanup_fn,
        provider=provider,
        folder_uid=folder_uid,
        ksm_creds_record_uid=ksm_creds_record_uid,
    ):
        transcript.add_phase(phase)
        km_output.emit_terminal(f"[live-smoke] {phase.name}: {phase.status} ({phase.elapsed_ms}ms)")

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
        km_output.emit_err(
            f"live-smoke: SECRET LEAK DETECTED - refusing to write evidence file. warnings={leaks}"
        )
        sys.exit(EXIT_GENERIC)
    written_path = transcript.write(evidence_out)
    km_output.emit_terminal(f"[live-smoke] transcript: {written_path}")
    summary = transcript.summary()
    if summary["failed"] > 0:
        sys.exit(EXIT_GENERIC)
    sys.exit(EXIT_OK)
