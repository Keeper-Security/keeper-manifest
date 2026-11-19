"""Universal Secrets Sync (USS) discovery and apply helpers for the workflow/EPM mixin.

Drives Commander ``pam universal-sync-config`` (alias ``usc``) add/edit/remove and
optional ``pam universal-sync-run``. Available in keepercommander 18.0.5+; guarded
by a module-presence capability check so older pins fail closed with an upgrade hint.
"""

from __future__ import annotations

import re
from typing import Any

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.redact import redact_command_output
from keeper_manifest.providers._commander.uss import (
    _uss_add_kwargs,
    _uss_dry_run_outcome,
    _uss_edit_kwargs,
    _uss_remove_kwargs,
    _uss_run_kwargs,
)
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_keepercommander_version_for_apply,
    _ensure_vault_session_synced,
    _is_live_commander_params,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_command import (
    _run_commander_verb,
)
from keeper_manifest.providers.commander_cli import _plan_changes

_USS_COMMAND_MODULE = "keepercommander.commands.universalsecretsync"
_UPGRADE_KEEPERCOMMANDER = (
    "upgrade keepercommander to 18.0.5+ (pam universal-sync-config) "
    "or use --provider mock for offline planning"
)
_USS_EMPTY_LIST_HINT = "No Universal Sync configurations found"
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*m")


def _uss_list_rows_from_output(result: Any, stdout: str) -> list[dict[str, Any]]:
    """Normalize Commander USS list output into row dicts."""
    import json

    if isinstance(result, list):
        return [dict(row) for row in result if isinstance(row, dict)]

    raw = _ANSI_ESCAPE_RE.sub("", stdout.strip())
    if not raw or _USS_EMPTY_LIST_HINT in raw:
        return []
    if not raw.startswith(("[", "{")):
        return []
    try:
        rows = json.loads(raw)
    except json.JSONDecodeError:
        return []
    if isinstance(rows, list):
        return [dict(row) for row in rows if isinstance(row, dict)]
    if isinstance(rows, dict):
        nested = rows.get("sync_configs") or rows.get("configs") or rows.get("rows")
        if isinstance(nested, list):
            return [dict(row) for row in nested if isinstance(row, dict)]
    return []


def _ensure_uss_available() -> None:
    """Fail closed when the installed Commander predates USS (18.0.5)."""
    import importlib

    _ensure_keepercommander_version_for_apply()
    try:
        importlib.import_module(_USS_COMMAND_MODULE)
    except ImportError as exc:
        raise CapabilityError(
            reason=(
                "Universal Secrets Sync is unavailable: keepercommander is missing "
                f"{_USS_COMMAND_MODULE} (requires 18.0.5+)"
            ),
            next_action=_UPGRADE_KEEPERCOMMANDER,
        ) from exc


def apply_secrets_sync_plan(
    provider: Any,
    plan: Plan,
    *,
    dry_run: bool = False,
) -> list[ApplyOutcome]:
    """Apply ``keeper-secrets-sync.v1`` rows through Commander ``pam universal-sync-config``."""
    if not dry_run:
        _ensure_uss_available()

    outcomes: list[ApplyOutcome] = []
    command_classes: dict[str, Any] = {}
    run_after: list[Any] = []

    for change in _plan_changes(plan):
        if change.kind is ChangeKind.CONFLICT:
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=change.keeper_uid or "",
                    action="conflict",
                    details={"reason": change.reason or "blocked"},
                )
            )
            continue

        if change.kind is ChangeKind.CREATE:
            kwargs = _uss_add_kwargs(change)
            if dry_run:
                outcomes.append(_uss_dry_run_outcome(change, kwargs, "create"))
                continue
            _run_commander_verb(
                provider._with_keeper_session_refresh,
                provider._get_keeper_params,
                command_module=_USS_COMMAND_MODULE,
                command_name="PAMUniversalSyncConfigAddCommand",
                kwargs=kwargs,
                change=change,
                cache=command_classes,
                cache_key="add",
                failure_label="keeper-secrets-sync.v1 config add",
                next_action=_UPGRADE_KEEPERCOMMANDER,
            )
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=str(kwargs["network"]),
                    action="create",
                    details={"dry_run": False, "kwargs": kwargs},
                )
            )
            if (change.after or {}).get("run_after_apply"):
                run_after.append(change)
            continue

        if change.kind is ChangeKind.UPDATE:
            kwargs = _uss_edit_kwargs(change)
            if dry_run:
                outcomes.append(_uss_dry_run_outcome(change, kwargs, "update"))
                continue
            _run_commander_verb(
                provider._with_keeper_session_refresh,
                provider._get_keeper_params,
                command_module=_USS_COMMAND_MODULE,
                command_name="PAMUniversalSyncConfigEditCommand",
                kwargs=kwargs,
                change=change,
                cache=command_classes,
                cache_key="edit",
                failure_label="keeper-secrets-sync.v1 config edit",
                next_action=_UPGRADE_KEEPERCOMMANDER,
            )
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=str(kwargs["network"]),
                    action="update",
                    details={"dry_run": False, "kwargs": kwargs},
                )
            )
            if (change.after or {}).get("run_after_apply"):
                run_after.append(change)
            continue

        if change.kind is ChangeKind.DELETE:
            kwargs = _uss_remove_kwargs(change)
            if dry_run:
                outcomes.append(_uss_dry_run_outcome(change, kwargs, "delete"))
                continue
            _run_commander_verb(
                provider._with_keeper_session_refresh,
                provider._get_keeper_params,
                command_module=_USS_COMMAND_MODULE,
                command_name="PAMUniversalSyncConfigRemoveCommand",
                kwargs=kwargs,
                change=change,
                cache=command_classes,
                cache_key="remove",
                failure_label="keeper-secrets-sync.v1 config remove",
                next_action=_UPGRADE_KEEPERCOMMANDER,
            )
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=str(kwargs["network"]),
                    action="delete",
                    details={"dry_run": False, "kwargs": kwargs},
                )
            )
            continue

        outcomes.append(
            ApplyOutcome(
                uid_ref=change.uid_ref or "",
                keeper_uid=change.keeper_uid or "",
                action="noop",
                details={"dry_run": dry_run, "skipped": change.kind.value},
            )
        )

    for change in run_after:
        kwargs = _uss_run_kwargs(change)
        _run_commander_verb(
            provider._with_keeper_session_refresh,
            provider._get_keeper_params,
            command_module=_USS_COMMAND_MODULE,
            command_name="PAMUniversalSyncRunCommand",
            kwargs=kwargs,
            change=change,
            cache=command_classes,
            cache_key="run",
            failure_label="keeper-secrets-sync.v1 run",
            next_action=_UPGRADE_KEEPERCOMMANDER,
        )
        outcomes.append(
            ApplyOutcome(
                uid_ref=change.uid_ref or "",
                keeper_uid=str(kwargs["network"]),
                action="run",
                details={"dry_run": False, "kwargs": kwargs},
            )
        )

    return outcomes


def discover_secrets_sync(provider: Any, manifest_source: Any) -> dict[str, Any]:
    """Return live USS configs keyed by network (PAM cloud config) record UID.

    Commander's list command prints JSON to stdout, so capture and parse it.
    """
    import contextlib
    import importlib
    import io

    try:
        _ensure_uss_available()
        cls = getattr(
            importlib.import_module(_USS_COMMAND_MODULE),
            "PAMUniversalSyncConfigListCommand",
        )
    except CapabilityError:
        raise
    except (ImportError, AttributeError) as exc:
        raise CapabilityError(
            reason=f"Commander USS discovery is unavailable: {exc}",
            next_action=_UPGRADE_KEEPERCOMMANDER,
        ) from exc

    _ = manifest_source

    def _run() -> dict[str, Any]:
        params = provider._get_keeper_params()
        if _is_live_commander_params(params) and not bool(getattr(params, "record_cache", None)):
            _ensure_vault_session_synced(params)
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            result = cls().execute(params, format="json")
        rows = _uss_list_rows_from_output(result, buffer.getvalue())
        return {
            str(row["record_uid"]): row for row in rows if isinstance(row.get("record_uid"), str)
        }

    try:
        return provider._with_keeper_session_refresh(_run)
    except CapabilityError:
        raise
    except Exception as exc:
        clean_exc = redact_command_output(None, str(exc))
        raise CapabilityError(
            reason=f"Commander USS discovery failed: {type(exc).__name__}: {clean_exc}",
            next_action="verify Commander can list universal sync configs",
        ) from exc


__all__ = ["apply_secrets_sync_plan", "discover_secrets_sync"]
