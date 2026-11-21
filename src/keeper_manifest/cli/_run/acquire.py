"""Credential acquisition for `keeper-manifest run`.

Wraps ``keeper_manifest.secrets.bootstrap`` so the rest of the broker can call a single
function and get back a dict of env-var name → value pairs that represent
the short-lived KSM credential.

The function is designed to be mock-safe: tests pass a ``_acquire_fn``
replacement; production code leaves it at the default.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# The real implementation queries KSM via the bootstrap module.  It is
# imported lazily so the module can be imported in environments that do not
# have keeper_secrets_manager_core installed (e.g. CI running dry-run only).

_DEFAULT_CONFIG_PATH = Path.home() / ".keeper" / "keeper-manifest-run-ksm-config.json"

NON_SECRET_BROKER_ENV_KEYS: frozenset[str] = frozenset(
    {
        "KEEPER_MANIFEST_IDENTITY",
        "KEEPER_MANIFEST_SCOPE",
        "KEEPER_MANIFEST_TTL_SECONDS",
        "KEEPER_MANIFEST_KSM_CONFIG",
    }
)


def extract_acquired_secret_values(credential_vars: Mapping[str, str]) -> tuple[str, ...]:
    """Return deduplicated non-empty secret values granted by acquisition.

    Non-secret broker metadata keys (identity, scope, TTL, config file path)
    are explicitly excluded so redaction preserves benign diagnostics and
    paths while scrubbing both high-entropy tokens and low-entropy passphrases.
    """
    seen: dict[str, None] = {}
    for key, value in credential_vars.items():
        if key in NON_SECRET_BROKER_ENV_KEYS:
            continue
        if isinstance(value, str) and value:
            seen.setdefault(value, None)
    return tuple(seen)


@dataclass(frozen=True)
class AcquiredCredentials:
    """Credential environment variables paired with provenance-bounded secrets."""

    credential_vars: dict[str, str]
    acquired_secret_values: tuple[str, ...]

    @classmethod
    def from_credential_vars(cls, credential_vars: Mapping[str, str]) -> AcquiredCredentials:
        env_copy = dict(credential_vars)
        return cls(
            credential_vars=env_copy,
            acquired_secret_values=extract_acquired_secret_values(env_copy),
        )


def acquire_credentials(
    *,
    scope_uids: list[str],
    identity_id: str,
    ttl_seconds: int = 900,
    ksm_config_path: Path | None = None,
    _acquire_fn: Callable[..., dict[str, str]] | None = None,
) -> AcquiredCredentials:
    """Acquire credentials and bundle provenance-bounded secret values."""
    raw_vars = acquire_credential(
        scope_uids=scope_uids,
        identity_id=identity_id,
        ttl_seconds=ttl_seconds,
        ksm_config_path=ksm_config_path,
        _acquire_fn=_acquire_fn,
    )
    return AcquiredCredentials.from_credential_vars(raw_vars)


def acquire_credential(
    *,
    scope_uids: list[str],
    identity_id: str,
    ttl_seconds: int = 900,
    ksm_config_path: Path | None = None,
    _acquire_fn: Callable[..., dict[str, str]] | None = None,
) -> dict[str, str]:
    """Return a dict of env-var name → value for the resolved credential.

    In production this calls the KSM bootstrap machinery to obtain a
    short-lived scoped credential.  Tests replace ``_acquire_fn`` with a
    lightweight stub.

    The returned dict is *additive* - it is merged on top of the calling
    process environment by ``inject.py``.  Keys follow the ``KEEPER_*``
    convention used by ``EnvLoginHelper``.

    Parameters
    ----------
    scope_uids:
        List of Keeper resource UIDs the credential must cover (from the
        manifest's ``resources[].uid_ref`` fields).
    identity_id:
        Human-readable identity name; used only for audit / log annotation.
    ttl_seconds:
        Requested credential lifetime in seconds (manifest ``ttl_seconds``).
    ksm_config_path:
        Override the KSM config path.  Defaults to
        ``~/.keeper/keeper-manifest-run-ksm-config.json``.
    _acquire_fn:
        Test seam - if supplied, called instead of the real KSM bootstrap.
        Must return a ``dict[str, str]`` of env vars.
    """
    if _acquire_fn is not None:
        return _acquire_fn(
            scope_uids=scope_uids,
            identity_id=identity_id,
            ttl_seconds=ttl_seconds,
        )

    return _real_acquire(
        scope_uids=scope_uids,
        identity_id=identity_id,
        ttl_seconds=ttl_seconds,
        ksm_config_path=ksm_config_path or _DEFAULT_CONFIG_PATH,
    )


_PASSTHROUGH_ENV = "KEEPER_MANIFEST_RUN_ALLOW_PASSTHROUGH"


def _real_acquire(
    *,
    scope_uids: list[str],
    identity_id: str,
    ttl_seconds: int,
    ksm_config_path: Path,
) -> dict[str, str]:
    """Resolve KSM credentials for the child process.

    The fully-scoped path (mint a per-invocation scoped KSM application,
    return its config) requires Keeper's scoped-client API which is not yet
    public.  Until that ships, two modes are supported:

    1. **Default (fail-closed)**: this function raises ``CapabilityError``
       when invoked in production. The caller (``keeper-manifest run``) propagates the
       error and the child is **never** executed with operator-level creds.
    2. **Explicit passthrough opt-in**: when ``KEEPER_MANIFEST_RUN_ALLOW_PASSTHROUGH=1``
       is set, the existing KSM config file at *ksm_config_path* (if any)
       is forwarded to the child along with identity metadata. This mode
       exists for early-adopter testing only and prints a one-line warning
       to stderr on every invocation.

    Either way the child always receives ``KEEPER_MANIFEST_IDENTITY`` and
    ``KEEPER_MANIFEST_SCOPE`` env vars so wrapped tools can introspect the
    intended identity context.
    """
    import os
    import sys

    from keeper_manifest.core.errors import CapabilityError

    passthrough_raw = os.environ.get(_PASSTHROUGH_ENV, "").strip().lower()
    passthrough_allowed = passthrough_raw in {"1", "true", "yes", "on"}

    if not passthrough_allowed:
        raise CapabilityError(
            reason=(
                f"keeper-manifest run cannot mint scoped credentials for identity "
                f"{identity_id!r}: the KSM scoped-client API required "
                "for true short-lived per-invocation credentials is not "
                "yet available in the open Keeper SDK."
            ),
            next_action=(
                "Either: (a) re-run with --dry-run to inspect the planned "
                "credential context without executing the child; or "
                f"(b) set {_PASSTHROUGH_ENV}=1 to opt into the passthrough "
                "mode that forwards your existing unscoped KSM config file to "
                "the child (preview-only; manifest scope and TTL are unenforced)."
            ),
        )

    sys.stderr.write(
        f"warning: {_PASSTHROUGH_ENV}=1 is set; child process will inherit "
        f"the existing unscoped KSM config at {ksm_config_path} rather than "
        "receive a scoped per-invocation credential; manifest resource scope "
        "and TTL are unenforced in passthrough mode. Do not use in production.\n"
    )

    config_env: dict[str, str] = {}
    if ksm_config_path.exists():
        config_env["KEEPER_MANIFEST_KSM_CONFIG"] = str(ksm_config_path)

    return {
        **config_env,
        "KEEPER_MANIFEST_IDENTITY": identity_id,
        "KEEPER_MANIFEST_SCOPE": ",".join(scope_uids),
        "KEEPER_MANIFEST_TTL_SECONDS": str(ttl_seconds),
    }


def build_fake_acquire(env_vars: dict[str, str]) -> Callable[..., dict[str, str]]:
    """Test helper: return an ``_acquire_fn`` that always returns ``env_vars``."""

    def _fake(**_kwargs: Any) -> dict[str, str]:
        return dict(env_vars)

    return _fake
