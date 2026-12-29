"""Desired-vs-live diff for ``pam-connection-profile.v1`` (offline)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.diff_helpers import _live_rows
from keeper_manifest.core.domains.pam.models_connection_profile import (
    PamConnectionProfileManifestV1,
)


def _ref_leaf(value: Any, prefix: str = "keeper-vault:records:") -> str:
    text = str(value or "")
    return text.removeprefix(prefix)


def _profile_port(payload: Mapping[str, Any]) -> Any:
    for key in ("port", "override_port", "connections_override_port"):
        value = payload.get(key)
        if value not in (None, ""):
            return value
    protocol = payload.get("protocol")
    if protocol not in (None, ""):
        nested = payload.get(str(protocol))
        if isinstance(nested, Mapping):
            value = nested.get("port")
            if value not in (None, ""):
                return value
    database = payload.get("database")
    if isinstance(database, Mapping):
        value = database.get("port")
        if value not in (None, ""):
            return value
    return None


def _target_record_uid(uid_ref: str, payload: Mapping[str, Any]) -> str:
    for key in ("record_uid_ref", "record_uid", "keeper_uid"):
        value = payload.get(key)
        if value not in (None, ""):
            return _ref_leaf(value)
    return _ref_leaf(uid_ref)


def _row_uid(key: str, row: Mapping[str, Any]) -> str:
    for field in ("record_uid", "record_uid_ref", "keeper_uid", "uid_ref"):
        value = row.get(field)
        if value not in (None, ""):
            return _ref_leaf(value)
    return _ref_leaf(key)


def _index_live_rows(live: Mapping[str, Any] | None) -> dict[str, tuple[str, dict[str, Any]]]:
    by_uid: dict[str, tuple[str, dict[str, Any]]] = {}
    for key, row in _live_rows(live):
        uid = _row_uid(key, row)
        by_uid.setdefault(uid, (uid, row))
    return by_uid


def _desired_readback(payload: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    protocol = payload.get("protocol")
    if protocol not in (None, ""):
        out["protocol"] = {"postgres": "postgresql", "mssql": "sql-server"}.get(
            str(protocol), str(protocol)
        )
    port = _profile_port(payload)
    if port not in (None, ""):
        out["port"] = int(str(port))
    if payload.get("recording_quality") == "off":
        out["recording"] = False
    for key in ("recording", "typescript_recording", "connections_enabled", "key_events"):
        if key in payload:
            out[key] = payload[key]
    for key in ("pam_config_uid_ref", "admin_user_uid_ref", "launch_user_uid_ref"):
        if payload.get(key):
            out[key] = (
                str(payload[key]).split(":", 2)[2]
                if str(payload[key]).startswith(("keeper-vault:", "pam-environment:"))
                else str(payload[key])
            )
    if payload.get("launch_credentials"):
        out["launch_user_uid_ref"] = _ref_leaf(payload["launch_credentials"])
    if payload.get("pam_profile") is True:
        out["pam_profile"] = True
    return out


def _live_readback_subset(
    desired: Mapping[str, Any],
    live_row: Mapping[str, Any],
) -> dict[str, Any]:
    before: dict[str, Any] = {}
    if "protocol" in desired and live_row.get("protocol") not in (None, ""):
        before["protocol"] = str(live_row["protocol"])
    if "port" in desired:
        port = live_row.get("port")
        if port in (None, ""):
            port = live_row.get("connections_override_port")
        if port not in (None, ""):
            before["port"] = int(str(port))
    for key in desired:
        if key not in {"port", "protocol"} and key in live_row:
            before[key] = live_row[key]
    return before


def compute_connection_profile_diff(
    manifest: PamConnectionProfileManifestV1,
    live: Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,  # noqa: ARG004 - reserved when live snapshots exist
) -> list[Change]:
    """Classify connection profiles against optional live PAM resource readback."""
    name = manifest_name or manifest.name
    changes: list[Change] = []
    by_uid = _index_live_rows(live)

    for idx, profile in enumerate(manifest.profiles):
        payload = profile.model_dump(mode="python", exclude_none=True, exclude_unset=True)
        uid_ref_value = getattr(profile, "uid_ref", None)
        uid_ref = str(uid_ref_value) if uid_ref_value is not None else f"{name}.profiles.{idx}"
        title_value = getattr(profile, "name", None)
        title = str(title_value) if title_value is not None else uid_ref
        target_uid = _target_record_uid(uid_ref, payload)
        live_match = by_uid.get(target_uid)
        if live_match is not None:
            keeper_uid, live_row = live_match
            desired = _desired_readback(payload)
            before = _live_readback_subset(desired, live_row)
            kind = ChangeKind.NOOP if before == desired else ChangeKind.UPDATE
            changes.append(
                Change(
                    kind=kind,
                    uid_ref=uid_ref,
                    resource_type="pam_connection_profile",
                    title=title,
                    keeper_uid=keeper_uid,
                    before=before,
                    after=payload,
                    reason="no drift" if kind is ChangeKind.NOOP else None,
                    manifest_name=name,
                ),
            )
            continue
        changes.append(
            Change(
                kind=ChangeKind.CREATE,
                uid_ref=uid_ref,
                resource_type="pam_connection_profile",
                title=title,
                before={},
                after=payload,
                manifest_name=name,
            ),
        )

    return changes


__all__ = ["compute_connection_profile_diff"]
