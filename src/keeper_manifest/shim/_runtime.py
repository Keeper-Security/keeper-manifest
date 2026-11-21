"""Shared runtime helpers for the public shim API."""

from __future__ import annotations

import contextlib
import io
from collections.abc import Callable, Sequence
from pathlib import Path

import click

from keeper_manifest.core.errors import CapabilityError, ManifestError, SchemaError
from keeper_manifest.shim._types import ShimCommandResult, _redact_sensitive_args


def _as_path(value: str | Path) -> Path:
    return value if isinstance(value, Path) else Path(value)


def _optional_path(value: str | Path | None) -> Path | None:
    return None if value is None else _as_path(value)


def _exit_code_from_system_exit(exc: SystemExit) -> int:
    if exc.code is None:
        return 0
    if isinstance(exc.code, int):
        return exc.code
    return 1


def _capture_direct(args: Sequence[str], callback: Callable[[], int | None]) -> ShimCommandResult:
    stdout = io.StringIO()
    stderr = io.StringIO()
    exit_code = 0
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        try:
            maybe_exit_code = callback()
            if isinstance(maybe_exit_code, int):
                exit_code = maybe_exit_code
        except SystemExit as exc:
            exit_code = _exit_code_from_system_exit(exc)
        except click.ClickException as exc:
            exc.show(file=stderr)
            exit_code = exc.exit_code
        except (CapabilityError, SchemaError, ManifestError) as exc:
            stderr.write(f"{exc}\n")
            exit_code = (
                5
                if isinstance(exc, CapabilityError)
                else (2 if isinstance(exc, SchemaError) else 1)
            )
        except click.Abort:
            stderr.write("Aborted!\n")
            exit_code = 1
    return ShimCommandResult(
        exit_code, stdout.getvalue(), stderr.getvalue(), _redact_sensitive_args(args)
    )


def _main_context(
    provider: str, folder_uid: str | None, ksm_creds_record_uid: str | None = None
) -> click.Context:
    from keeper_manifest.cli.main import dispatch_main, main

    ctx = click.Context(main)
    dispatch_main(ctx, provider, folder_uid, ksm_creds_record_uid)
    return ctx


def _run_keeper_manifest_main(args: Sequence[str]) -> int | None:
    from keeper_manifest.cli.main import main

    result = main.main(args=list(args), prog_name="keeper-manifest", standalone_mode=False)
    return result if isinstance(result, int) else None


def _run_click_command(
    command: click.Command,
    args: Sequence[str],
    prog_name: str,
) -> int | None:
    result = command.main(args=list(args), prog_name=prog_name, standalone_mode=False)
    return result if isinstance(result, int) else None


def _with_provider_args(
    args: Sequence[str],
    provider: str,
    folder_uid: str | None,
) -> list[str]:
    full_args: list[str] = []
    full_args.extend(["--provider", provider])
    if folder_uid is not None:
        full_args.extend(["--folder-uid", folder_uid])
    full_args.extend(args)
    return full_args


def _without_option(args: Sequence[str], flag: str) -> list[str]:
    cleaned: list[str] = []
    skip_next = False
    for item in args:
        if skip_next:
            skip_next = False
            continue
        if item == flag:
            skip_next = True
            continue
        cleaned.append(item)
    return cleaned
