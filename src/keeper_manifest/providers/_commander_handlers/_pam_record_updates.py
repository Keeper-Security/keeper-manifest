"""Change existing PAM records in place, and create generated PAM passwords.

``pam project extend`` only adds records. It skips an existing record, so a
changed host never reached the vault, and it matches by title, so a renamed
record was created a second time. ``pam project update`` merges into the exact
record UID and never creates or removes one.
"""

from __future__ import annotations

import copy
import json
import secrets
from collections.abc import Iterable, Iterator, Mapping
from typing import Any

from pydantic import SecretStr

from keeper_manifest.core.boundaries import fs as km_fs
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError, OwnershipError
from keeper_manifest.core.metadata import MARKER_FIELD_LABEL, decode_marker
from keeper_manifest.providers._write_leases import (
    acquire_write_lease,
    consume_write_lease,
    params_tenant_context,
    require_verified_owner_flag,
)

# Plain record fields only. Credentials are never sent on an update. Connection,
# rotation, attachment and SaaS settings have their own apply steps.
_RESOURCE_FIELDS = frozenset(
    {
        "title",
        "notes",
        "host",
        "port",
        "ssl_verification",
        "operating_system",
        "instance_name",
        "instance_id",
        "provider_group",
        "provider_region",
        "use_ssl",
        "database_id",
        "database_type",
        "domain_name",
        "alternative_ips",
        "directory_id",
        "directory_type",
        "user_match",
    }
)
_UPDATABLE_FIELDS: dict[str, frozenset[str]] = {
    "pamMachine": _RESOURCE_FIELDS,
    "pamDatabase": _RESOURCE_FIELDS,
    "pamDirectory": _RESOURCE_FIELDS,
    "pamUser": frozenset(
        {"title", "notes", "login", "distinguished_name", "connect_database", "managed"}
    ),
}
_PASSWORD_SOURCES = ("password", "password_ksm_ref", "password_env_ref")


def _user_rows(source: Mapping[str, Any]) -> Iterator[dict[str, Any]]:
    for row in source.get("users") or []:
        if isinstance(row, dict):
            yield row
    for resource in source.get("resources") or []:
        if isinstance(resource, Mapping):
            for row in resource.get("users") or []:
                if isinstance(row, dict):
                    yield row


def with_generated_passwords(source: dict[str, Any], changes: Iterable[Change]) -> dict[str, Any]:
    """Return *source* with a new password for each ``generate: true`` user being created.

    The value exists only in the returned copy. Existing users are left alone.
    """
    created = {c.uid_ref or c.title for c in changes if c.kind is ChangeKind.CREATE}

    def _needs_password(row: Mapping[str, Any]) -> bool:
        return (
            row.get("generate") is True
            and (row.get("uid_ref") or row.get("title")) in created
            and not any(row.get(key) for key in _PASSWORD_SOURCES)
        )

    if not any(_needs_password(row) for row in _user_rows(source)):
        return source
    out = copy.deepcopy(source)
    for row in _user_rows(out):
        if _needs_password(row):
            row["password"] = SecretStr(secrets.token_urlsafe(32))
    return out


def pam_record_update_rows(changes: Iterable[Change]) -> list[tuple[Change, dict[str, Any]]]:
    """Return the changed plain fields of each owned PAM record, pinned to its UID."""
    rows: list[tuple[Change, dict[str, Any]]] = []
    for change in changes:
        allowed = _UPDATABLE_FIELDS.get(change.resource_type)
        # A reason marks an adoption or a marker retry: those claim a record, not change it.
        if change.kind is not ChangeKind.UPDATE or allowed is None or change.reason:
            continue
        fields = {
            key: value
            for key, value in (change.after or {}).items()
            if key in allowed and value is not None
        }
        if not fields:
            continue
        if not change.keeper_uid:
            raise CapabilityError(
                reason=f"{change.resource_type} '{change.title}' has no verified UID to update",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action="re-run plan, then apply",
            )
        row = {"title": change.title, **fields}
        rows.append((change, {**row, "uid": change.keeper_uid, "type": change.resource_type}))
    return rows


def assert_update_targets_owned(
    params: Any,
    rows: Iterable[tuple[Change, dict[str, Any]]],
    *,
    manifest_name: str,
    api: Any,
    vault: Any,
) -> None:
    """Sync, then prove again that this manifest and this account own every target."""
    from keeper_manifest.core.boundaries.identity import select_unique_by_key

    api.sync_down(params)
    owners = getattr(params, "record_owner_cache", None)
    tenant_id, mc_context_id = params_tenant_context(params)
    for change, row in rows:
        uid = row["uid"]
        record = vault.KeeperRecord.load(params, uid)
        marker_field = select_unique_by_key(
            getattr(record, "custom", None) or [],
            key=lambda field: field.label,
            target=MARKER_FIELD_LABEL,
            entity_label="ownership marker field",
        )
        marker = (
            decode_marker(marker_field.value[0])
            if marker_field is not None and marker_field.value
            else None
        )
        owner_ok = require_verified_owner_flag(owners, uid)
        owned = (
            owner_ok
            and marker is not None
            and marker.get("manifest") == manifest_name
            and marker.get("uid_ref") == change.uid_ref
        )
        if not owned:
            raise OwnershipError(
                reason=f"{change.resource_type} '{change.title}' is not owned by this manifest",
                uid_ref=change.uid_ref,
                resource_type=change.resource_type,
                next_action="re-run plan; the record or its ownership marker changed",
            )
        revision = str(
            getattr(record, "revision", None) or (marker or {}).get("last_applied_at") or "verified"
        )
        _verified, lease = acquire_write_lease(
            [{"uid": uid, "title": change.title}],
            id_key=lambda item: str(item["uid"]),
            name_key=lambda item: str(item["title"]),
            action="update",
            tenant_id=tenant_id,
            mc_context_id=mc_context_id,
            resource_type=change.resource_type,
            observed_revision=revision,
            owner_proof=owner_ok,
            target_id=uid,
            entity_label=change.resource_type,
        )
        consume_write_lease(
            lease,
            target_id=uid,
            action="update",
            tenant_id=tenant_id,
            mc_context_id=mc_context_id,
            observed_revision=revision,
        )


def run_pam_project_update(
    run_cmd: Any, rows: Iterable[tuple[Change, dict[str, Any]]], *, config_uid: str
) -> None:
    """Hand the pinned rows to ``pam project update`` through an owner-only file."""
    pam_data: dict[str, list[dict[str, Any]]] = {"resources": [], "users": []}
    for change, row in rows:
        pam_data["users" if change.resource_type == "pamUser" else "resources"].append(row)
    with km_fs.private_temp_root(prefix=".km-pam-") as tmp_root:
        path = km_fs.write_text_atomic(
            tmp_root,
            "update.json",
            json.dumps({"pam_data": pam_data}),
            mode=0o600,
            label="pam project update payload",
        )
        run_cmd(["pam", "project", "update", "--config", config_uid, "--file", str(path)])
