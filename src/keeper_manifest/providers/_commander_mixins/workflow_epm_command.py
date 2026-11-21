"""Shared Commander command runner for workflow/EPM family mixins."""

from __future__ import annotations

import sys
from typing import Any

from keeper_manifest.core.diff import Change
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.redact import (
    extract_structured_secrets,
    redact,
    redact_command_output,
)
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_keepercommander_version_for_apply,
)

_DEFAULT_ENSURE_VERSION = _ensure_keepercommander_version_for_apply
_VAULT_BACKED_COMMAND_MODULE_SUFFIXES: tuple[str, ...] = (
    "workflow.config_commands",
    "tunnel_and_connections",
    "universalsecretsync",
    "pam_saas.config",
    "pam_saas.user",
    "pam_cloud.",
    "pam.cnapp_commands",
    "discoveryrotation",
)


def _invoke_ensure_commander_version() -> None:
    if _ensure_keepercommander_version_for_apply is not _DEFAULT_ENSURE_VERSION:
        _ensure_keepercommander_version_for_apply()
        return
    for mod_name in (
        "keeper_manifest.providers._commander_mixins.workflow_epm",
        "keeper_manifest.providers._commander_mixins.workflow_epm_privileged",
        "keeper_manifest.providers._commander_handlers.privileged_access",
        "keeper_manifest.providers._commander_handlers.workflow_epm",
    ):
        mod = sys.modules.get(mod_name)
        if mod is not None:
            fn = getattr(mod, "_ensure_keepercommander_version_for_apply", None)
            if callable(fn) and fn is not _DEFAULT_ENSURE_VERSION:
                fn()
                return
    _ensure_keepercommander_version_for_apply()


def _workflow_error_matches(exc: BaseException, hints: tuple[str, ...]) -> bool:
    if not hints:
        return False
    text = str(exc).lower()
    return any(hint in text for hint in hints)


def _run_commander_verb(
    session_refresh_fn: Any,
    get_params_fn: Any,
    *,
    command_module: str,
    command_name: str,
    kwargs: dict[str, Any],
    change: Change,
    cache: dict[str, Any],
    cache_key: str,
    failure_label: str,
    next_action: str,
    idempotent_error_hints: tuple[str, ...] = (),
) -> Any:
    """Lazy-import a Commander command, execute it, and normalize provider errors."""
    import importlib  # noqa: PLC0415

    _invoke_ensure_commander_version()
    if cache_key not in cache:
        try:
            cls = getattr(importlib.import_module(command_module), command_name)
        except (ImportError, AttributeError) as exc:
            raise CapabilityError(
                reason=f"Commander {command_name} is unavailable: {exc}",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action=next_action,
            ) from exc
        cache[cache_key] = cls

    cls = cache[cache_key]

    def _run() -> Any:
        params = get_params_fn()
        if command_module.endswith("pedm.pedm_admin"):
            from keeper_manifest.providers._commander_mixins._shared import (
                _hydrate_enterprise_session,
            )

            _hydrate_enterprise_session(params)
        elif command_module.endswith("audit_alerts"):
            from keeper_manifest.providers._commander_mixins._shared import (
                _ensure_enterprise_session_queried,
            )

            _ensure_enterprise_session_queried(params)
        elif any(
            command_module.endswith(sfx) or f".{sfx}" in command_module
            for sfx in _VAULT_BACKED_COMMAND_MODULE_SUFFIXES
        ):
            from keeper_manifest.providers._commander_mixins._shared import (
                _ensure_vault_session_synced,
                _is_live_commander_params,
            )

            if _is_live_commander_params(params) and not bool(
                getattr(params, "record_cache", None)
            ):
                _ensure_vault_session_synced(params)
        return cls().execute(params, **kwargs)

    known_secrets = extract_structured_secrets(kwargs)
    try:
        return session_refresh_fn(_run)
    except CapabilityError as exc:
        if _workflow_error_matches(exc, idempotent_error_hints):
            return {"idempotent": True, "error": str(exc)}
        raise
    except Exception as exc:
        if _workflow_error_matches(exc, idempotent_error_hints):
            return {
                "idempotent": True,
                "error": redact_command_output(None, str(exc), extra_secrets=known_secrets),
            }
        clean_exc = redact_command_output(None, str(exc), extra_secrets=known_secrets)
        raise CapabilityError(
            reason=f"{failure_label} failed: {type(exc).__name__}: {clean_exc}",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action=next_action,
            context={"kwargs": redact(kwargs)},
        ) from exc
