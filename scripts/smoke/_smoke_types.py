from __future__ import annotations

import logging
import shlex
from collections.abc import Sequence
from dataclasses import dataclass

import _state
import identity

from keeper_manifest.core.redact import redact_command_output

log = logging.getLogger("sdk_smoke.smoke")


@dataclass(frozen=True)
class SmokeRunContext:
    """Run-scoped profile metadata.

    ``node_uid`` is smoke-side metadata only. The SDK CLI does not have
    ``keeper-manifest plan/apply --node`` support yet, so this runner deliberately does not
    forward it to SDK subprocesses.
    """

    profile: identity.SmokeProfile
    node_uid: str | None = None

    @property
    def project_name(self) -> str:
        return self.profile.project_name

    @property
    def title_prefix(self) -> str:
        return self.profile.title_prefix


def _default_context() -> SmokeRunContext:
    return SmokeRunContext(profile=identity.DEFAULT_PROFILE)


class SmokeError(Exception):
    pass


class PreflightError(Exception):
    pass


class TenantConstraintError(Exception):
    pass


def _tail_text(
    text: str | None,
    *,
    max_lines: int = _state.SDK_OUTPUT_TAIL_LINES,
    argv: Sequence[str] | str | None = None,
) -> str:
    if not text:
        return "<empty>"
    redacted = redact_command_output(argv, text)
    lines = redacted.splitlines()
    omitted = max(0, len(lines) - max_lines)
    tail = "\n".join(lines[-max_lines:])
    if omitted:
        return f"... ({omitted} line(s) omitted)\n{tail}"
    return tail


def _format_sdk_failure(
    prefix: str,
    *,
    command: list[str],
    returncode: int,
    stdout_tail: str,
    stderr_tail: str,
) -> str:
    return "\n".join(
        [
            f"{prefix}: exit_code={returncode}",
            f"command: {_quote_cmd(command)}",
            "stdout_tail:",
            stdout_tail,
            "stderr_tail:",
            stderr_tail,
        ]
    )


def _quote_cmd(command: list[str]) -> str:
    return redact_command_output(command, " ".join(shlex.quote(part) for part in command))


class SdkCommandError(Exception):
    def __init__(
        self,
        *,
        args: list[str],
        command: list[str],
        returncode: int,
        stdout: str = "",
        stderr: str = "",
    ) -> None:
        self.args_list = list(args)
        self.command = list(command)
        self.returncode = returncode
        self.stdout_tail = _tail_text(stdout, argv=self.command)
        self.stderr_tail = _tail_text(stderr, argv=self.command)
        super().__init__(
            _format_sdk_failure(
                "sdk command failed",
                command=self.command,
                returncode=returncode,
                stdout_tail=self.stdout_tail,
                stderr_tail=self.stderr_tail,
            )
        )
