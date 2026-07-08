"""Shared Commander command runner for workflow/EPM family mixins."""

from __future__ import annotations

from typing import Any

from keeper_manifest.core.diff import Change
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_keepercommander_version_for_apply,
)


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

    _ensure_keepercommander_version_for_apply()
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
        return cls().execute(params, **kwargs)

    try:
        return session_refresh_fn(_run)
    except CapabilityError as exc:
        if _workflow_error_matches(exc, idempotent_error_hints):
            return {"idempotent": True, "error": str(exc)}
        raise
    except Exception as exc:
        if _workflow_error_matches(exc, idempotent_error_hints):
            return {"idempotent": True, "error": str(exc)}
        raise CapabilityError(
            reason=f"{failure_label} failed: {type(exc).__name__}: {exc}",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action=next_action,
            context={"kwargs": kwargs},
        ) from exc
