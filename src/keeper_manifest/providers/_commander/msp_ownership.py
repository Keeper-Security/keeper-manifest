"""Ownership notes for managed companies.

Commander has no field on a managed company that can hold an ownership marker.
The marker is kept in one private record in the signed-in admin's vault, in the
same way as for ``keeper-enterprise.v1``. The record must be owned by the admin
and must not be shared.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.metadata import encode_marker, is_accepted_manager
from keeper_manifest.providers._commander.enterprise import (
    _enterprise_sidecar_enterprise_id,
    _enterprise_sidecar_record,
    _write_owned_sidecar,
)

_FAMILY = "msp-environment.v1"


def msp_sidecar_title(params: Any) -> str:
    return f"km_sidecar_index::msp::{_enterprise_sidecar_enterprise_id(params)}"


def load_msp_markers(params: Any) -> dict[str, dict[str, Any]]:
    """Return ``{mc_enterprise_id: marker}``. An untrusted note raises, never returns."""
    if not isinstance(getattr(params, "record_cache", None), Mapping):
        return {}
    selected = _enterprise_sidecar_record(params, "", title=msp_sidecar_title(params))
    if selected is None:
        return {}
    try:
        parsed = json.loads(selected[1].get("notes") or "{}")
    except (TypeError, ValueError):
        raise CapabilityError(
            reason="MSP ownership note is unreadable",
            next_action=f"inspect the vault record {msp_sidecar_title(params)!r}",
        ) from None
    if not isinstance(parsed, Mapping):
        raise CapabilityError(
            reason="MSP ownership note is unreadable",
            next_action=f"inspect the vault record {msp_sidecar_title(params)!r}",
        )
    rows = parsed.get("managed_companies")
    if not isinstance(rows, Mapping):
        return {}
    return {str(key): dict(value) for key, value in rows.items() if isinstance(value, Mapping)}


def save_msp_markers(params: Any, markers: Mapping[str, Mapping[str, Any]]) -> bool:
    expected_doc: dict[str, Any] = {
        "kind": "km_sidecar_index",
        "family": _FAMILY,
        "managed_companies": {str(k): dict(v) for k, v in markers.items()},
    }
    return _write_owned_sidecar(
        params,
        msp_sidecar_title(params),
        expected_doc,
        entity_label="MSP ownership sidecar",
    )


def apply_msp_markers(rows: list[dict[str, Any]], params: Any) -> list[dict[str, Any]]:
    """Attach stored markers to rows, matched only by managed-company ID."""
    markers = load_msp_markers(params)
    for row in rows:
        marker = markers.get(str(row.get("mc_enterprise_id") or ""))
        if marker is None or not is_accepted_manager(marker.get("manager")):
            continue
        # ``manager`` on an MSP row is the manifest that owns it, not the tool name.
        row["marker"] = {**marker, "uid_ref": row["name"]}
        row["manager"] = str(marker.get("manifest") or "")
    return rows


def msp_marker(*, name: str, manifest: str) -> dict[str, Any]:
    return encode_marker(uid_ref=name, manifest=manifest, resource_type="managed_company")
