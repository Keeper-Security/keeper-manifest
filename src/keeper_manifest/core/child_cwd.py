"""Private working directories for subprocesses that parse command names/files."""

from __future__ import annotations

import os
import tempfile
from collections.abc import Iterator, Mapping
from contextlib import contextmanager

_PATH_ENV_VARS = (
    "KEEPER_CONFIG_FILE",
    "KEEPER_CONFIG",
    "KEEPER_COMMANDER_CONFIG",
)


@contextmanager
def private_child_cwd() -> Iterator[str]:
    """Yield a fresh private cwd, removed as soon as the child has exited.

    Some command-line programs interpret files in their current directory as
    commands or configuration. Never start those programs in an untrusted
    manifest checkout.
    """
    with tempfile.TemporaryDirectory(prefix="keeper-manifest-child-") as path:
        yield path


def sanitize_pythonpath(value: str) -> str:
    """Drop empty, ``.``, and relative entries from a ``PYTHONPATH`` string.

    Python's safe-path flag (``-P``) excludes the script directory and empty
    ``PYTHONPATH`` entries, but relative entries such as ``.`` still resolve
    against the child process's working directory. Preserving valid absolute
    entries keeps explicit installations (for example an editable ``src`` tree
    or pinned SDK checkout) usable when running from a private cwd.
    """
    cleaned = [
        entry
        for entry in value.split(os.pathsep)
        if entry and entry != "." and os.path.isabs(entry)
    ]
    return os.pathsep.join(cleaned)


def child_env_for_private_cwd(env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Copy *env*, anchoring config path variables and sanitizing ``PYTHONPATH``."""
    result = dict(os.environ if env is None else env)
    for name in _PATH_ENV_VARS:
        value = result.get(name)
        if value and value.strip():
            result[name] = os.path.abspath(os.path.expanduser(value))
    if "PYTHONPATH" in result:
        cleaned_pp = sanitize_pythonpath(result["PYTHONPATH"])
        if cleaned_pp:
            result["PYTHONPATH"] = cleaned_pp
        else:
            result.pop("PYTHONPATH", None)
    return result
