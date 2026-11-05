"""Kwargs builders for Commander ``pam universal-sync-config`` (USS).

Maps ``keeper-secrets-sync.v1`` change rows onto the argparse ``dest`` names of
``keepercommander.commands.universalsecretsync`` (Commander 18.0.5+). The
``--enabled`` / ``--dry-run`` flags take the strings ``'true'`` / ``'false'``.
"""

from __future__ import annotations

from typing import Any

from keeper_manifest.core.diff import Change
from keeper_manifest.core.interfaces import ApplyOutcome


def _network(change: Change) -> str:
    after = change.after or {}
    return str(
        change.title
        or change.keeper_uid
        or after.get("network_uid")
        or after.get("network_uid_ref")
        or ""
    )


def _bool_flag(value: Any) -> str:
    return "true" if bool(value) else "false"


def _uss_add_kwargs(change: Change) -> dict[str, Any]:
    after = change.after or {}
    kwargs: dict[str, Any] = {
        "network": _network(change),
        "enabled": _bool_flag(after.get("enabled", True)),
        "dry_run": _bool_flag(after.get("dry_run", False)),
    }
    folders = [str(f) for f in (after.get("folders") or []) if f]
    if folders:
        kwargs["folder"] = folders
    if after.get("sync_identity_uid"):
        kwargs["sync_identity"] = str(after["sync_identity_uid"])
    if after.get("vault_name"):
        kwargs["vault_name"] = str(after["vault_name"])
    if after.get("object_storage_bucket"):
        kwargs["object_storage_bucket"] = str(after["object_storage_bucket"])
    return kwargs


def _uss_edit_kwargs(change: Change) -> dict[str, Any]:
    return _uss_add_kwargs(change)


def _uss_remove_kwargs(change: Change) -> dict[str, Any]:
    return {"network": _network(change)}


def _uss_run_kwargs(change: Change) -> dict[str, Any]:
    return {"network": _network(change)}


def _uss_dry_run_outcome(change: Change, kwargs: dict[str, Any], action: str) -> ApplyOutcome:
    return ApplyOutcome(
        uid_ref=change.uid_ref or "",
        keeper_uid=_network(change),
        action=action,
        details={"dry_run": True, "kwargs": kwargs},
    )


__all__ = [
    "_uss_add_kwargs",
    "_uss_dry_run_outcome",
    "_uss_edit_kwargs",
    "_uss_remove_kwargs",
    "_uss_run_kwargs",
]
