"""Public dataclasses returned by ``keeper_manifest.shim``."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from keeper_manifest.core.redact import (
    _ARGV_REDACTED,
    _redact_argv,
)

_REDACTION_PLACEHOLDER = "***REDACTED***"


def _redact_sensitive_args(args: Sequence[str]) -> tuple[str, ...]:
    """Strip secret-bearing values from a CLI arglist using the canonical argv redactor.

    Defense-in-depth for ``ShimCommandResult.args``, which is JSON-serialized
    by Commander's ``migrate.py``. Delegates directly to
    ``keeper_manifest.core.redact._redact_argv`` while preserving the shim's
    diagnostic placeholder sentinel (``***REDACTED***``).
    """
    raw = list(args)
    redacted = _redact_argv(raw)
    out: list[str] = []
    for orig, entry in zip(raw, redacted, strict=True):
        if entry == _ARGV_REDACTED and orig != _ARGV_REDACTED:
            out.append(_REDACTION_PLACEHOLDER)
        elif _ARGV_REDACTED in entry and _ARGV_REDACTED not in orig:
            out.append(entry.replace(_ARGV_REDACTED, _REDACTION_PLACEHOLDER))
        else:
            out.append(entry)
    return tuple(out)


@dataclass(frozen=True)
class ShimCommandResult:
    """Captured result from an in-process Keeper Manifest CLI command invocation."""

    exit_code: int
    stdout: str
    stderr: str
    args: tuple[str, ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, "args", _redact_sensitive_args(self.args))


@dataclass(frozen=True)
class ImportResult(ShimCommandResult):
    """Result returned by ``adopt``."""

    run_dir: Path
    output: Path | None = None
    manifest_yaml: str | None = None


@dataclass(frozen=True)
class ApplyResult(ShimCommandResult):
    """Result returned by ``apply``."""

    manifest_path: Path | None = None
    dry_run: bool = False


@dataclass(frozen=True)
class VerifyResult(ShimCommandResult):
    """Result returned by ``verify``."""

    run_dir: Path | None = None


@dataclass(frozen=True)
class AuditExplanation:
    """Structured summary from ``keeper-manifest audit explain``."""

    path: Path
    entry_count: int
    failure_count: int
    operation_counts: dict[str, int]
    suspicious_patterns: tuple[str, ...]
    time_span: tuple[str | None, str | None]


@dataclass(frozen=True)
class Bundle:
    """Result returned by ``bundle``."""

    exit_code: int
    manifest_path: Path
    output_dir: Path
    index_path: Path | None
    dry_run: bool
    stdout: str
