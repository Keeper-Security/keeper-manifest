"""Desired-vs-live diff for ``keeper-enterprise-api-key.v1`` manifests."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.enterprise.models_enterprise_api_key import (
    EnterpriseApiKeyManifestV1,
    EnterpriseApiKeyRole,
)
from keeper_manifest.core.domains.vault._diff_helpers import (
    _extract_live_marker,
    _owned_by_current_manifest,
)

_RESOURCE_TYPE = "enterprise_api_key"
_DELETE_SKIP_REASON = "unmanaged enterprise API key; pass allow_delete=True to revoke"


def compute_enterprise_api_key_diff(
    manifest: EnterpriseApiKeyManifestV1,
    live: Mapping[str, Any] | Sequence[Mapping[str, Any]] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,
) -> list[Change]:
    """Classify desired Enterprise Public API keys against Commander list output.

    Public API keys are immutable after generation. Role drift is therefore a
    planner conflict instead of UPDATE; operators must revoke and recreate.
    """

    manifest_name = manifest_name or "keeper-enterprise-api-key"
    live_rows_with_markers = [
        (_normalise_live_row(row), _extract_live_marker(row)) for row in _live_rows(live)
    ]
    live_rows = [pair[0] for pair in live_rows_with_markers]
    live_by_name = _index_live_by_name(live_rows)
    desired_names = {_name_key(key.name) for key in manifest.api_keys}

    changes: list[Change] = []
    matched_names: set[str] = set()
    for key in manifest.api_keys:
        desired_payload = key.model_dump(mode="python", exclude_none=True)
        title = key.name
        name_key = _name_key(key.name)
        candidates = live_by_name.get(name_key, [])

        if not candidates:
            if key.external:
                changes.append(
                    Change(
                        kind=ChangeKind.NOOP,
                        uid_ref=key.uid_ref,
                        resource_type=_RESOURCE_TYPE,
                        title=title,
                        before={},
                        after=desired_payload,
                        reason="external: enterprise API key adopted by reference",
                        manifest_name=manifest_name,
                    )
                )
                continue
            changes.append(
                Change(
                    kind=ChangeKind.CREATE,
                    uid_ref=key.uid_ref,
                    resource_type=_RESOURCE_TYPE,
                    title=title,
                    before={},
                    after=desired_payload,
                    manifest_name=manifest_name,
                )
            )
            continue

        matched_names.add(name_key)
        live_row = candidates[0]
        keeper_uid = str(live_row.get("keeper_uid") or "")
        if len(candidates) > 1:
            changes.append(
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=key.uid_ref,
                    resource_type=_RESOURCE_TYPE,
                    title=title,
                    keeper_uid=keeper_uid,
                    before={"candidate_count": len(candidates), "name": key.name},
                    after=desired_payload,
                    reason=f"duplicate live enterprise API keys named {key.name!r}",
                    manifest_name=manifest_name,
                )
            )
            continue

        live_roles = _normalise_roles(live_row.get("roles"))
        desired_roles = _role_tuples(key.roles)
        if live_roles != desired_roles:
            changes.append(
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=key.uid_ref,
                    resource_type=_RESOURCE_TYPE,
                    title=title,
                    keeper_uid=keeper_uid,
                    before={**live_row, "roles": _roles_payload(live_roles)},
                    after=desired_payload,
                    reason="enterprise API key roles are immutable; revoke and recreate",
                    manifest_name=manifest_name,
                )
            )
            continue

        changes.append(
            Change(
                kind=ChangeKind.NOOP,
                uid_ref=key.uid_ref,
                resource_type=_RESOURCE_TYPE,
                title=title,
                keeper_uid=keeper_uid,
                before={**live_row, "roles": _roles_payload(live_roles)},
                after=desired_payload,
                manifest_name=manifest_name,
            )
        )

    for live_row, live_marker in live_rows_with_markers:
        name = str(live_row.get("name") or "")
        name_key = _name_key(name)
        if not name_key or name_key in matched_names or name_key in desired_names:
            continue
        keeper_uid = str(live_row.get("keeper_uid") or "")
        uid_ref = str(live_row.get("uid_ref") or name)
        owned = _owned_by_current_manifest(
            live_marker,
            uid_ref=uid_ref,
            manifest_name=manifest_name,
            resource_type=_RESOURCE_TYPE,
        )
        if not owned:
            changes.append(
                Change(
                    kind=ChangeKind.SKIP,
                    uid_ref=uid_ref,
                    resource_type=_RESOURCE_TYPE,
                    title=name,
                    keeper_uid=keeper_uid,
                    before=live_row,
                    after={},
                    reason=(
                        "unmanaged enterprise_api_key "
                        "(no keeper-manifest ownership marker); never deleted"
                    ),
                    manifest_name=manifest_name,
                )
            )
            continue
        if allow_delete:
            changes.append(
                Change(
                    kind=ChangeKind.DELETE,
                    uid_ref=uid_ref,
                    resource_type=_RESOURCE_TYPE,
                    title=name,
                    keeper_uid=keeper_uid,
                    before=live_row,
                    after={},
                    manifest_name=manifest_name,
                )
            )
        else:
            changes.append(
                Change(
                    kind=ChangeKind.SKIP,
                    uid_ref=uid_ref,
                    resource_type=_RESOURCE_TYPE,
                    title=name,
                    keeper_uid=keeper_uid,
                    before=live_row,
                    after={},
                    reason=_DELETE_SKIP_REASON,
                    manifest_name=manifest_name,
                )
            )

    return changes


def _live_rows(
    live: Mapping[str, Any] | Sequence[Mapping[str, Any]] | None,
) -> list[Mapping[str, Any]]:
    if live is None:
        return []
    if isinstance(live, Mapping):
        for key in ("api_keys", "tokens", "enterprise_api_keys"):
            rows = live.get(key)
            if isinstance(rows, Sequence) and not isinstance(rows, str | bytes | bytearray):
                return [row for row in rows if isinstance(row, Mapping)]
        return []
    return [row for row in live if isinstance(row, Mapping)]


def _normalise_live_row(row: Mapping[str, Any]) -> dict[str, Any]:
    token_id = (
        row.get("token_id")
        or row.get("enterprisePublicApiTokenId")
        or row.get("enterprise_public_api_token_id")
        or row.get("keeper_uid")
    )
    name = row.get("name") or ""
    roles = row.get("roles", row.get("integrations", []))
    return {
        "uid_ref": str(row.get("uid_ref") or name),
        "keeper_uid": str(token_id or ""),
        "token_id": str(token_id or ""),
        "enterprise_id": row.get("enterprise_id"),
        "name": str(name),
        "status": row.get("status"),
        "issued_date": row.get("issued_date", row.get("issuedDate")),
        "expiration_date": row.get("expiration_date", row.get("expirationDate")),
        "roles": roles,
    }


def _index_live_by_name(rows: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        key = _name_key(str(row.get("name") or ""))
        if key:
            out.setdefault(key, []).append(row)
    return out


def _normalise_roles(raw: Any) -> tuple[tuple[str, str], ...]:
    if raw is None:
        return ()
    if isinstance(raw, str):
        values: list[Any] = [part.strip() for part in raw.split(",") if part.strip()]
    elif isinstance(raw, Sequence) and not isinstance(raw, bytes | bytearray):
        values = list(raw)
    else:
        values = [raw]

    roles: list[tuple[str, str]] = []
    for item in values:
        if isinstance(item, str):
            name, action = _split_role_spec(item)
        elif isinstance(item, Mapping):
            name = str(
                item.get("name")
                or item.get("role_name")
                or item.get("roleName")
                or item.get("api_integration_type_name")
                or item.get("apiIntegrationTypeName")
                or ""
            )
            action = item.get("action", item.get("action_type", item.get("actionType", "read")))
        else:
            continue
        role_name = name.strip().upper()
        if not role_name:
            continue
        roles.append((role_name, _normalise_action(action)))
    return tuple(sorted(roles))


def _role_tuples(roles: Sequence[EnterpriseApiKeyRole]) -> tuple[tuple[str, str], ...]:
    return tuple(sorted((role.name, role.action) for role in roles))


def _roles_payload(roles: tuple[tuple[str, str], ...]) -> list[dict[str, str]]:
    return [{"name": name, "action": action} for name, action in roles]


def _split_role_spec(spec: str) -> tuple[str, str]:
    if ":" not in spec:
        return spec, "read"
    name, action = spec.split(":", 1)
    return name, action


def _normalise_action(raw: Any) -> str:
    if raw is None:
        return "read"
    text = str(raw).strip().lower()
    if text in {"2", "read_write", "read-write", "readwrite", "rw"}:
        return "read_write"
    return "read"


def _name_key(name: str) -> str:
    return name.strip().casefold()


__all__ = ["compute_enterprise_api_key_diff"]
