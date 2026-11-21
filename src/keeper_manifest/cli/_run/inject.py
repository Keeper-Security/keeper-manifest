"""Environment-variable injection for `keeper-manifest run`.

Merges a credential dict on top of the current process environment,
following the same KEEPER_* convention used by ``EnvLoginHelper``.  The
result is a fresh dict (never mutates ``os.environ``) that is passed
directly to ``os.execvpe``.

Security model
--------------
Ambient ``KEEPER_*`` and ``KSM_*`` variables (passwords, session tokens, device
keys, KSM application configs) are **stripped** from the base environment before
the scoped credential vars are overlaid.  This prevents silent broad-credential
inheritance: the child process receives only the identity metadata and config
pointer that Keeper Manifest explicitly minted, never leftover operator credentials.
"""

from __future__ import annotations

import os

# Any env key starting with one of these prefixes is considered an ambient
# Keeper credential and must not be forwarded to child processes verbatim.
#
# ``KEEPER_`` alone is not sufficient: ``KSM_CONFIG`` / ``KSM_CONFIG_BASE64`` /
# ``KSM_TOKEN`` are independently honoured as credential sources elsewhere in
# this codebase (``auth/helper.py``, ``secrets/ksm.py``, ``integrations/eso_bridge.py``),
# so leaving them in place would hand the confined child the operator's full,
# unscoped KSM application credential and defeat the per-resource scoping that
# ``keeper-manifest run`` exists to enforce.
_AMBIENT_CREDENTIAL_PREFIXES = ("KEEPER_", "KSM_")

# Exact names that do not share the prefixes above.
_AMBIENT_CREDENTIAL_NAMES = frozenset(
    {
        "KEEPER_CREDENTIAL",
        "KSM_CONFIG_FILE",
        "TF_VAR_ksm_config",
    }
)


def _is_ambient_credential_var(name: str) -> bool:
    """Return True when *name* is an ambient Keeper/KSM credential carrier."""
    if name in _AMBIENT_CREDENTIAL_NAMES:
        return True
    return any(name.startswith(prefix) for prefix in _AMBIENT_CREDENTIAL_PREFIXES)


def _scrub_ambient_keeper_vars(env: dict[str, str]) -> dict[str, str]:
    """Remove all ambient Keeper/KSM credential vars from *env* (returns a new dict)."""
    return {k: v for k, v in env.items() if not _is_ambient_credential_var(k)}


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

    Ambient ``KEEPER_*``, ``KSM_*``, ``KEEPER_CREDENTIAL``, ``KSM_CONFIG_FILE``,
    and ``TF_VAR_ksm_config`` variables are stripped before ``credential_vars``
    are applied so the child never inherits broad operator credentials, while
    benign environment variables (``PATH``, ``HOME``, ``LANG``, ``LC_*``) and
    the caller's ``base_env`` / ``os.environ`` remain untouched.
    """
    env = dict(base_env if base_env is not None else os.environ)
    env = _scrub_ambient_keeper_vars(env)
    env.update(credential_vars)
    return env
