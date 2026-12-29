"""Shared runtime helpers for the public shim API."""

from __future__ import annotations

import contextlib
import io
import unicodedata
from collections.abc import Callable, Sequence
from pathlib import Path

import click

from keeper_manifest.core.errors import CapabilityError, ManifestError, SchemaError
from keeper_manifest.shim._types import ShimCommandResult, _redact_sensitive_args

_INVISIBLE_OR_LINE_CHARS: frozenset[str] = frozenset(
    {"\u0085", "\u00a0", "\u200b", "\u200c", "\u200d", "\u2028", "\u2029", "\ufeff"}
)
_UNICODE_DASH_CHARS: frozenset[str] = frozenset(
    {
        "\u2010",
        "\u2011",
        "\u2012",
        "\u2013",
        "\u2014",
        "\u2015",
        "\u2212",
        "\ufe58",
        "\ufe63",
        "\uff0d",
    }
)
_ALLOWED_REPORT_BOOL_FLAGS: frozenset[str] = frozenset(
    {"--json", "--summary", "--strict", "--verbose", "-v", "--quiet", "-q", "--no-color", "--help"}
)
_ALLOWED_REPORT_VALUE_FLAGS: frozenset[str] = frozenset(
    {"--format", "--days", "--limit", "--status"}
)


def _has_unsafe_shim_chars(value: str) -> bool:
    return any(
        ord(ch) < 0x20
        or ord(ch) == 0x7F
        or ch in _INVISIBLE_OR_LINE_CHARS
        or unicodedata.category(ch) == "Cf"
        or (unicodedata.category(ch).startswith("Z") and ch != " ")
        for ch in value
    )


def _starts_with_dash_like(value: str) -> bool:
    stripped = value.lstrip()
    if not stripped:
        return False
    first = stripped[0]
    if first == "-" or first in _UNICODE_DASH_CHARS:
        return True
    folded = unicodedata.normalize("NFKC", stripped)
    return bool(folded and (folded[0] == "-" or folded[0] in _UNICODE_DASH_CHARS))


def _validate_shim_arg(value: str, *, label: str) -> str:
    """Reject control/invisible chars, Unicode whitespace, and dash-like option injection."""
    if _has_unsafe_shim_chars(value):
        raise ValueError(
            f"shim {label} must not contain control characters or invisible characters"
        )
    if _starts_with_dash_like(value):
        raise ValueError(f"shim {label} must not start with '-'")
    return value


def _validate_report_args(report_args: Sequence[str]) -> tuple[str, ...]:
    """Allow only safe read-only flags and non-flag positional values in shim report_args."""
    validated: list[str] = []
    items = [str(arg) for arg in report_args]
    idx = 0
    while idx < len(items):
        tok = items[idx]
        if _has_unsafe_shim_chars(tok):
            raise ValueError("shim report_args must not contain control or invisible characters")
        if tok in _ALLOWED_REPORT_BOOL_FLAGS:
            validated.append(tok)
            idx += 1
            continue
        if "=" in tok and tok.startswith("--"):
            flag, val = tok.split("=", 1)
            if flag in _ALLOWED_REPORT_VALUE_FLAGS and val and not _starts_with_dash_like(val):
                validated.append(tok)
                idx += 1
                continue
            raise ValueError(f"shim report_args flag is not allowed: {tok!r}")
        if tok in _ALLOWED_REPORT_VALUE_FLAGS:
            if idx + 1 >= len(items):
                raise ValueError(f"shim report_args flag {tok!r} requires a value")
            val = _validate_shim_arg(items[idx + 1], label=f"report_args value for {tok}")
            validated.extend([tok, val])
            idx += 2
            continue
        if _starts_with_dash_like(tok):
            raise ValueError(f"shim report_args flag is not allowed: {tok!r}")
        validated.append(tok)
        idx += 1
    return tuple(validated)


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
