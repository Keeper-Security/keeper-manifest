"""Kwargs builders for Commander ``pam universal-sync-config`` (USS).

Maps ``keeper-secrets-sync.v1`` change rows onto the argparse ``dest`` names of
``keepercommander.commands.universalsecretsync`` (Commander 18.0.5+). The
``--enabled`` / ``--dry-run`` flags take the strings ``'true'`` / ``'false'``.
"""

from __future__ import annotations

import base64
import re
from typing import Any

from keeper_manifest.core.diff import Change
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.providers.commander_cli import _ref_leaf

_CANONICAL_USS_UID_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")
_USS_REF_PREFIXES: tuple[str, ...] = (
    "keeper-vault:records:",
    "pam-environment:pam_configurations:",
    "pam-environment:resources:",
)


def _strip_uss_ref(value: Any) -> str:
    text = str(value or "").strip()
    for prefix in _USS_REF_PREFIXES:
        text = _ref_leaf(text, prefix)
    return text


def _is_canonical_uss_uid(value: Any) -> bool:
    if not isinstance(value, str) or not _CANONICAL_USS_UID_RE.fullmatch(value):
        return False
    try:
        raw = base64.urlsafe_b64decode((value + "==").encode("ascii"))
    except Exception:  # noqa: BLE001
        return False
    return len(raw) == 16


def _require_canonical_uss_uid(value: Any, *, field_name: str, change: Change) -> str:
    cleaned = _strip_uss_ref(value)
    if not _is_canonical_uss_uid(cleaned):
        raise CapabilityError(
            reason=(
                f"keeper-secrets-sync.v1 {field_name} requires a canonical "
                "22-character Keeper record UID; titles and unverified refs are refused"
            ),
            uid_ref=change.uid_ref,
            resource_type=change.resource_type,
            next_action=f"set {field_name} to an exact 22-character owned Keeper record UID",
        )
    return cleaned


def _network_raw(change: Change) -> str:
    after = change.after or {}
    before = change.before or {}
    for candidate in (
        change.keeper_uid,
        after.get("network_uid"),
        after.get("network_uid_ref"),
        before.get("network_uid"),
        before.get("network_uid_ref"),
    ):
        if candidate not in (None, ""):
            return _strip_uss_ref(candidate)
    return ""


def _network(change: Change) -> str:
    return _require_canonical_uss_uid(_network_raw(change), field_name="network_uid", change=change)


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
        kwargs["sync_identity"] = _require_canonical_uss_uid(
            after["sync_identity_uid"], field_name="sync_identity_uid", change=change
        )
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
        keeper_uid=str(kwargs.get("network") or _network_raw(change)),
        action=action,
        details={"dry_run": True, "kwargs": kwargs},
    )


__all__ = [
    "_network_raw",
    "_require_canonical_uss_uid",
    "_uss_add_kwargs",
    "_uss_dry_run_outcome",
    "_uss_edit_kwargs",
    "_uss_remove_kwargs",
    "_uss_run_kwargs",
]
