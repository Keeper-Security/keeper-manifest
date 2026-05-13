"""Environment-variable injection for `keeper-manifest run`.

Merges a credential dict on top of the current process environment,
following the same KEEPER_* convention used by ``EnvLoginHelper``.  The
result is a fresh dict (never mutates ``os.environ``) that is passed
directly to ``os.execvpe``.

Security model
--------------
Ambient ``KEEPER_*`` variables (passwords, session tokens, device keys, etc.)
are **stripped** from the base environment before the scoped credential vars
are overlaid.  This prevents silent broad-credential inheritance: the child
process receives only the identity metadata and config pointer that Keeper Manifest
explicitly minted, never leftover operator credentials.
"""

from __future__ import annotations

import os

# Any env key starting with this prefix is considered an ambient Keeper
# credential and must not be forwarded to child processes verbatim.
_KEEPER_PREFIX = "KEEPER_"


def _scrub_ambient_keeper_vars(env: dict[str, str]) -> dict[str, str]:
    """Remove all ambient KEEPER_* vars from *env* (returns a new dict)."""
    return {k: v for k, v in env.items() if not k.startswith(_KEEPER_PREFIX)}


def build_child_env(
    credential_vars: dict[str, str],
    *,
    base_env: dict[str, str] | None = None,
) -> dict[str, str]:
    """Return a sanitized environment with ``credential_vars`` overlaid.

    Parameters
    ----------
    credential_vars:
        Key/value pairs returned by ``acquire.acquire_credential``.  These
        are the *only* KEEPER_* vars that reach the child process.
    base_env:
        Environment to start from.  Defaults to ``os.environ``.  Tests pass
        an explicit dict to avoid ambient env pollution.

    Ambient ``KEEPER_*`` variables are stripped before ``credential_vars``
    are applied so the child never inherits broad operator credentials.
    """
    env = dict(base_env if base_env is not None else os.environ)
    env = _scrub_ambient_keeper_vars(env)
    env.update(credential_vars)
    return env
