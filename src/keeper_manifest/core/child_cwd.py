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


def sanitize_path(value: str) -> str:
    """Drop empty, ``.``, relative, cwd, and enclosing git-root entries from ``PATH``."""
    try:
        cwd = os.path.realpath(os.getcwd())
    except OSError:
        cwd = ""
    untrusted: set[str] = {cwd} if cwd else set()
    if cwd:
        cur = cwd
        while True:
            if os.path.exists(os.path.join(cur, ".git")):
                untrusted.add(cur)
                break
            parent = os.path.dirname(cur)
            if parent == cur:
                break
            cur = parent
    cleaned: list[str] = []
    for entry in value.split(os.pathsep):
        if not entry or entry == "." or not os.path.isabs(entry):
            continue
        real_entry = os.path.realpath(entry)
        if any(
            real_entry == root or real_entry.startswith(root + os.sep)
            for root in untrusted
            if root and root != os.sep
        ):
            continue
        cleaned.append(entry)
    return os.pathsep.join(cleaned)


_DANGEROUS_LOADER_ENV_KEYS: frozenset[str] = frozenset(
    {
        "BASH_ENV",
        "ENV",
        "GIT_ASKPASS",
        "GIT_SSH_COMMAND",
        "IFS",
        "NODE_OPTIONS",
        "OPENSSL_CONF",
        "PROMPT_COMMAND",
        "PYTHONHOME",
        "PYTHONINSPECT",
        "PYTHONOPT",
        "PYTHONSTARTUP",
        "PYTHONUSERBASE",
    }
)
_DANGEROUS_LOADER_ENV_PREFIXES: tuple[str, ...] = ("BASH_FUNC_", "DYLD_", "LD_", "TF_CLI_ARGS")


def _is_dangerous_loader_env_key(key: str) -> bool:
    upper = key.upper()
    return upper in _DANGEROUS_LOADER_ENV_KEYS or upper.startswith(_DANGEROUS_LOADER_ENV_PREFIXES)


def child_env_for_private_cwd(env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Copy *env*, drop loader/injection vars, and sanitize ``PYTHONPATH`` and ``PATH``."""
    from keeper_manifest.auth._config_probe import normalize_commander_config_path  # noqa: PLC0415

    source = os.environ if env is None else env
    result = {k: v for k, v in source.items() if not _is_dangerous_loader_env_key(k)}
    for name in _PATH_ENV_VARS:
        if name in result:
            raw_val = result.get(name)
            if raw_val and raw_val.strip():
                normalized = normalize_commander_config_path(raw_val)
                if normalized:
                    result[name] = os.path.abspath(os.path.expanduser(normalized))
                else:
                    result.pop(name, None)
    if "PYTHONPATH" in result:
        cleaned_pp = sanitize_pythonpath(result["PYTHONPATH"])
        if cleaned_pp:
            result["PYTHONPATH"] = cleaned_pp
        else:
            result.pop("PYTHONPATH", None)
    if "PATH" in result:
        cleaned_path = sanitize_path(result["PATH"])
        if cleaned_path:
            result["PATH"] = cleaned_path
        else:
            result.pop("PATH", None)
    return result
