"""Universal Secrets Sync (USS) discovery and apply helpers for the workflow/EPM mixin.

Drives Commander ``pam universal-sync-config`` (alias ``usc``) add/edit/remove and
optional ``pam universal-sync-run``. Available in keepercommander 18.0.5+; guarded
by a module-presence capability check so older pins fail closed with an upgrade hint.
"""

from __future__ import annotations

import contextlib
import io
import re
from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.redact import redact_command_output
from keeper_manifest.providers._commander.uss import (
    _network_raw,
    _require_canonical_uss_uid,
    _uss_add_kwargs,
    _uss_dry_run_outcome,
    _uss_edit_kwargs,
    _uss_remove_kwargs,
    _uss_run_kwargs,
)
from keeper_manifest.providers._commander_mixins._shared import (
    _coalesced_sync_down,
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
_USS_RUN_FAILURE_SNIPPETS: tuple[str, ...] = (
    "is down",
    "no connected gateways",
    "router returned a failure",
    "timed out after",
    "dry run failed:",
    "did not contain results",
)


def _preflight_owned_uss_uids(
    provider: Any,
    uid_pairs: tuple[tuple[str, str], ...],
    *,
    change: Change,
) -> Any:
    checked = [
        (field, _require_canonical_uss_uid(uid, field_name=field, change=change))
        for field, uid in uid_pairs
    ]

    def _check() -> Any:
        params = provider._get_keeper_params()
        if _is_live_commander_params(params):
            _coalesced_sync_down(params, force=True)
        elif not bool(getattr(params, "record_cache", None)):
            _ensure_vault_session_synced(params)
        owners = getattr(params, "record_owner_cache", None)
        for field, uid in checked:
            owner_entry = owners.get(uid) if isinstance(owners, Mapping) else None
            if getattr(owner_entry, "owner", None) is not True:
                raise CapabilityError(
                    reason=(
                        f"keeper-secrets-sync.v1 {field} {uid!r} native ownership is "
                        "unverified in record_owner_cache"
                    ),
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action=f"use a {field} record owned by the signed-in Keeper account",
                )
        return params

    return provider._with_keeper_session_refresh(_check)


def _assert_uss_run_output_succeeded(stdout: str, stderr: str, *, change: Change) -> None:
    combined_raw = f"{stdout}\n{stderr}"
    clean = _ANSI_ESCAPE_RE.sub("", combined_raw).strip()
    lower = clean.lower()
    if "\x1b[91m" in combined_raw or any(snippet in lower for snippet in _USS_RUN_FAILURE_SNIPPETS):
        scrubbed = redact_command_output(None, clean or "Universal Secrets Sync gateway error")
        raise CapabilityError(
            reason=f"keeper-secrets-sync.v1 run failed: {scrubbed}",
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action="verify the PAM Gateway is online and connected before running Universal Secrets Sync",
        )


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
            if dry_run:
                preview_net = _network_raw(change)
                after_d = change.after or {}
                preview_kwargs: dict[str, Any] = {
                    "network": preview_net,
                    "enabled": "true" if bool(after_d.get("enabled", True)) else "false",
                    "dry_run": "true" if bool(after_d.get("dry_run", False)) else "false",
                }
                outcomes.append(_uss_dry_run_outcome(change, preview_kwargs, "create"))
                continue
            kwargs = _uss_add_kwargs(change)
            add_pairs: list[tuple[str, str]] = [("network_uid", str(kwargs["network"]))]
            if "sync_identity" in kwargs:
                add_pairs.append(("sync_identity_uid", str(kwargs["sync_identity"])))
            verified_params = _preflight_owned_uss_uids(provider, tuple(add_pairs), change=change)
            _run_commander_verb(
                lambda fn: fn(),
                lambda verified_params=verified_params: verified_params,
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
            if dry_run:
                preview_net = _network_raw(change)
                after_d = change.after or {}
                preview_kwargs = {
                    "network": preview_net,
                    "enabled": "true" if bool(after_d.get("enabled", True)) else "false",
                    "dry_run": "true" if bool(after_d.get("dry_run", False)) else "false",
                }
                outcomes.append(_uss_dry_run_outcome(change, preview_kwargs, "update"))
                continue
            kwargs = _uss_edit_kwargs(change)
            edit_pairs: list[tuple[str, str]] = [("network_uid", str(kwargs["network"]))]
            if "sync_identity" in kwargs:
                edit_pairs.append(("sync_identity_uid", str(kwargs["sync_identity"])))
            verified_params = _preflight_owned_uss_uids(provider, tuple(edit_pairs), change=change)
            _run_commander_verb(
                lambda fn: fn(),
                lambda verified_params=verified_params: verified_params,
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
            if getattr(plan, "allow_delete", False) is not True:
                raise CapabilityError(
                    reason="keeper-secrets-sync.v1 DELETE requires --allow-delete",
                    uid_ref=change.uid_ref,
                    resource_type=change.resource_type,
                    next_action="rerun plan/apply with --allow-delete",
                )
            if dry_run:
                outcomes.append(
                    _uss_dry_run_outcome(change, {"network": _network_raw(change)}, "delete")
                )
                continue
            kwargs = _uss_remove_kwargs(change)
            verified_params = _preflight_owned_uss_uids(
                provider, (("network_uid", str(kwargs["network"])),), change=change
            )
            _run_commander_verb(
                lambda fn: fn(),
                lambda verified_params=verified_params: verified_params,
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
        verified_params = _preflight_owned_uss_uids(
            provider, (("network_uid", str(kwargs["network"])),), change=change
        )
        buf_out, buf_err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
            _run_commander_verb(
                lambda fn: fn(),
                lambda verified_params=verified_params: verified_params,
                command_module=_USS_COMMAND_MODULE,
                command_name="PAMUniversalSyncRunCommand",
                kwargs=kwargs,
                change=change,
                cache=command_classes,
                cache_key="run",
                failure_label="keeper-secrets-sync.v1 run",
                next_action=_UPGRADE_KEEPERCOMMANDER,
            )
        _assert_uss_run_output_succeeded(buf_out.getvalue(), buf_err.getvalue(), change=change)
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
