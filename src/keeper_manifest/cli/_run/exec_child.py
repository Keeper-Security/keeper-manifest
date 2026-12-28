"""Child-process exec wrapper for `keeper-manifest run`.

``os.execvpe`` replaces the current process image with the child.  On
success it never returns - the child's exit code becomes the process exit
code automatically.  On failure (e.g. command not found) it raises
``OSError``.

The wrapper is a thin function so tests can monkeypatch it without touching
``os.execvpe`` directly in production code.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Iterable

from keeper_manifest.core.boundaries.exec import execvpe_replace, resolve_safe_keeper_executable
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.redact import redact_command_output


def _sanitize_exec_path(raw_path: str | None) -> str:
    """Keep only absolute, non-empty PATH entries so relative/cwd shims cannot resolve."""
    if not raw_path:
        return ""
    return os.pathsep.join(
        entry
        for entry in raw_path.split(os.pathsep)
        if entry and entry != "." and os.path.isabs(entry)
    )


def exec_child(
    argv: list[str],
    env: dict[str, str],
    *,
    _execvpe: object = None,
    extra_secrets: Iterable[str | None] = (),
) -> None:
    """Replace the current process with ``argv[0]`` using ``env``.

    Parameters
    ----------
    argv:
        Full argument vector; ``argv[0]`` is the executable.
    env:
        Complete environment for the child (from ``inject.build_child_env``).
    _execvpe:
        Test seam - if supplied, called instead of ``os.execvpe``.  Must
        accept ``(file, args, env)`` positional args.  Production code must
        NEVER pass this argument.
    extra_secrets:
        Provenance-bounded secret values acquired for the child process.
        Scrubbed from any raised ``CapabilityError`` without treating benign
        ``env`` entries such as ``PATH`` or ``HOME`` as secrets.
    """
    if not argv:
        raise CapabilityError(
            reason="keeper-manifest run: child command is empty",
            next_action="provide a command after '--', e.g. 'keeper-manifest run --identity ID -- npm test'",
        )

    secrets_tuple = tuple(s for s in extra_secrets if isinstance(s, str) and s)
    executable = argv[0]
    safe_executable = redact_command_output(argv, executable, extra_secrets=secrets_tuple)

    # Resolve the executable through sanitized absolute PATH entries and reject
    # relative paths or candidates located inside the current working tree/checkout.
    has_sep = os.sep in executable or bool(os.altsep and os.altsep in executable)
    if has_sep and not os.path.isabs(executable):
        raise CapabilityError(
            reason=f"keeper-manifest run: refusing relative executable path: {safe_executable!r}",
            next_action="invoke an executable by name on an absolute PATH or by absolute path outside the checkout",
        )
    raw_path = env.get("PATH") if "PATH" in env else os.environ.get("PATH")
    safe_path = _sanitize_exec_path(raw_path)
    try:
        resolved = resolve_safe_keeper_executable(executable, search_path=safe_path)
    except ValueError as exc:
        safe_err = redact_command_output(argv, str(exc), extra_secrets=secrets_tuple)
        raise CapabilityError(
            reason=f"keeper-manifest run: refusing relative executable path: {safe_executable!r} ({safe_err})",
            next_action="invoke an executable by name on an absolute PATH or by absolute path outside the checkout",
        ) from None
    except FileNotFoundError as exc:
        msg = str(exc)
        if "not found in safe PATH" in msg or "not found or not executable" in msg:
            raise CapabilityError(
                reason=f"keeper-manifest run: executable not found: {safe_executable!r}",
                next_action="ensure the command is installed and on PATH",
            ) from None
        safe_err = redact_command_output(argv, msg, extra_secrets=secrets_tuple)
        raise CapabilityError(
            reason=(
                "keeper-manifest run: refusing executable inside working tree or checkout: "
                f"{safe_executable!r} ({safe_err})"
            ),
            next_action="install the command outside repositories/temp/writable directories",
        ) from None

    try:
        if _execvpe is not None:
            _execvpe(resolved, argv, env)  # type: ignore[operator]
        else:
            execvpe_replace(resolved, argv, env)
    except OSError as exc:
        safe_err = redact_command_output(argv, str(exc), extra_secrets=secrets_tuple)
        raise CapabilityError(
            reason=f"keeper-manifest run: exec failed for {safe_executable!r}: {safe_err}",
            next_action="check file permissions and that the binary is executable",
        ) from None

    # Unreachable in the happy path, but keeps static analysers happy.
    sys.exit(1)  # pragma: no cover
