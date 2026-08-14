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
import shutil
import sys

from keeper_manifest.core.errors import CapabilityError


def exec_child(
    argv: list[str],
    env: dict[str, str],
    *,
    _execvpe: object = None,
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
    """
    if not argv:
        raise CapabilityError(
            reason="keeper-manifest run: child command is empty",
            next_action="provide a command after '--', e.g. 'keeper-manifest run --identity ID -- npm test'",
        )

    executable = argv[0]

    # Resolve the executable through PATH so the error message is helpful
    # before we hand off to the kernel.
    resolved = shutil.which(executable, path=env.get("PATH", os.environ.get("PATH")))
    if resolved is None:
        raise CapabilityError(
            reason=f"keeper-manifest run: executable not found: {executable!r}",
            next_action="ensure the command is installed and on PATH",
        )

    execvpe = _execvpe if _execvpe is not None else os.execvpe
    try:
        execvpe(resolved, argv, env)  # type: ignore[operator]
    except OSError as exc:
        raise CapabilityError(
            reason=f"keeper-manifest run: exec failed for {executable!r}: {exc}",
            next_action="check file permissions and that the binary is executable",
        ) from exc

    # Unreachable in the happy path, but keeps static analysers happy.
    sys.exit(1)  # pragma: no cover
