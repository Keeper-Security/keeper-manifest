"""Module-level pure helpers for integrations Commander handler."""

from __future__ import annotations

import importlib
import io
import json
import logging
import os
import re
import tempfile
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.error import URLError
from urllib.parse import urlparse
from urllib.request import Request

from keeper_manifest.core.boundaries import fs as km_fs
from keeper_manifest.core.boundaries.net import (
    require_safe_url,
    safe_urlopen,
    validate_outbound_url,
)
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.outcome_helpers import (
    noop_outcome,
    outcome,
    reason_conflict_outcome,
)
from keeper_manifest.core.path_guard import confined_path, is_symlink_or_junction
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_keepercommander_version_for_apply,
)

_CANONICAL_RECORD_UID_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")

# ---------------------------------------------------------------------------
# Module-level pure helpers (no provider state)
# ---------------------------------------------------------------------------


def _plan_changes(plan: Plan) -> list[Change]:
    ordered = plan.ordered()
    seen = {id(change) for change in ordered}
    return ordered + [change for change in plan.changes if id(change) not in seen]


def _basic_outcome(change: Change, *, dry_run: bool) -> ApplyOutcome | None:
    if change.kind is ChangeKind.CONFLICT:
        return reason_conflict_outcome(change, default_reason="blocked")
    if change.kind in (ChangeKind.NOOP, ChangeKind.SKIP):
        details: dict[str, Any] = {"dry_run": dry_run, "skipped": change.kind.value}
        if change.reason:
            details["reason"] = change.reason
        return outcome(change, "noop", details)
    return None


def _payload_for(change: Change) -> dict[str, Any]:
    if change.kind is ChangeKind.DELETE:
        return dict(change.before or {})
    payload = dict(change.after or {})
    for key, value in (change.before or {}).items():
        payload.setdefault(key, value)
    return payload


def _alert_name(change: Change, payload: Mapping[str, Any]) -> str:
    # SDK alertUid is an independent event-correlation ID, not a command target.
    uid_keys = ("keeper_uid", "id", "alert_id")
    target_uid = _consistent_uid(
        {
            "planned_uid": change.keeper_uid,
            "before_uid": _consistent_uid(change.before or {}, *uid_keys),
            "after_uid": _consistent_uid(change.after or {}, *uid_keys),
        },
        "planned_uid",
        "before_uid",
        "after_uid",
    )
    if (
        change.kind is ChangeKind.UPDATE
        and "name" in (change.after or {})
        and (change.before or {}).get("name") != change.after["name"]
        and (change.before or {}).get("name")
        and target_uid is None
    ):
        raise CapabilityError(
            reason="audit alert rename requires a physical UID", uid_ref=change.uid_ref
        )
    if change.kind is not ChangeKind.CREATE:
        return str(
            target_uid
            or (change.before or {}).get("name")
            or change.title
            or payload.get("name")
            or change.uid_ref
        )
    return str(payload.get("name") or change.title or change.uid_ref)


def _audit_alert_kwargs(change: Change, payload: Mapping[str, Any]) -> dict[str, Any]:
    kwargs: dict[str, Any] = {"name": str(payload.get("name") or _alert_name(change, payload))}
    frequency = payload.get("frequency")
    if frequency:
        kwargs["frequency"] = str(frequency)
    event_types = payload.get("event_types") or []
    if event_types:
        kwargs["audit_event"] = list(event_types)
    active = payload.get("active")
    if active is not None:
        kwargs["active"] = "on" if bool(active) else "off"
    return kwargs


def _add_scim_options(kwargs: dict[str, Any], payload: Mapping[str, Any]) -> None:
    prefix = payload.get("prefix")
    if prefix is not None:
        kwargs["prefix"] = str(prefix)
    unique_groups = payload.get("unique_groups")
    if unique_groups is not None:
        kwargs["unique_groups"] = "on" if bool(unique_groups) else "off"


def _scim_target(change: Change) -> str:
    target = _consistent_uid(
        {
            "planned_uid": change.keeper_uid,
            "before_uid": (change.before or {}).get("keeper_uid"),
            "before_id": (change.before or {}).get("scim_id"),
            "after_uid": (change.after or {}).get("keeper_uid"),
            "after_id": (change.after or {}).get("scim_id"),
        },
        "planned_uid",
        "before_uid",
        "before_id",
        "after_uid",
        "after_id",
    )
    if target is not None:
        return target
    raise CapabilityError.from_command(
        family="integrations-identity.v1",
        command="ScimDeleteCommand",
        reason="keeper-integrations-identity.v1 SCIM update/delete requires scim_id or keeper_uid",
        uid_ref=change.uid_ref or "",
        resource_type=change.resource_type,
        next_action="refresh SCIM list output and set keeper_uid before update/delete",
    )


def _automator_target(change: Change) -> str:
    target = _consistent_uid(
        {
            "planned_uid": change.keeper_uid,
            "before_uid": (change.before or {}).get("keeper_uid"),
            "before_id": (change.before or {}).get("automator_id"),
            "after_uid": (change.after or {}).get("keeper_uid"),
            "after_id": (change.after or {}).get("automator_id"),
        },
        "planned_uid",
        "before_uid",
        "before_id",
        "after_uid",
        "after_id",
    )
    if target is not None and target.isdecimal() and int(target) > 0:
        return str(int(target))
    raise CapabilityError.from_command(
        family="integrations-identity.v1",
        command="AutomatorEditCommand",
        reason=(
            "keeper-integrations-identity.v1 automator update/delete requires a positive "
            "numeric automator_id / keeper_uid; refusing name fallback"
        ),
        uid_ref=change.uid_ref or "",
        resource_type=change.resource_type,
        next_action="refresh automator discovery output and set numeric keeper_uid before update/delete",
    )


def _automator_edit_kwargs(*, target: str, payload: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "target": target,
        "name": payload.get("name"),
        "url": payload.get("url"),
        "skill": list(payload.get("skills") or []),
    }


def _sso_row_is_cloud(row: Mapping[str, Any]) -> bool:
    flag = row.get("is_cloud")
    if flag in (None, ""):
        return True
    return _boolish(flag)


def _sso_settings_map(config: Any) -> dict[str, Any]:
    settings: dict[str, Any] = {}
    for setting in getattr(config, "ssoCloudSettingValue", []):
        name = getattr(setting, "settingName", None)
        if name:
            settings[str(name)] = setting
    return settings


def _sso_setting_value(settings: Mapping[str, Any], key: str) -> str | None:
    setting = settings.get(key)
    if setting is None:
        return None
    value = getattr(setting, "value", None)
    return None if value in (None, "") else str(value)


def _sso_protocol_to_type(protocol: Any) -> str:
    text = str(protocol or "").strip().lower()
    if "oidc" in text:
        return "oidc"
    return "saml"


def _sso_target(change: Change, payload: Mapping[str, Any] | None = None) -> str:
    _ = payload
    target = _consistent_uid(
        {
            "planned_uid": change.keeper_uid,
            "before_uid": (change.before or {}).get("keeper_uid"),
            "before_sp_id": (change.before or {}).get("sp_id"),
            "before_sso_id": (change.before or {}).get("sso_service_provider_id"),
            "after_uid": (change.after or {}).get("keeper_uid"),
            "after_sp_id": (change.after or {}).get("sp_id"),
            "after_sso_id": (change.after or {}).get("sso_service_provider_id"),
        },
        "planned_uid",
        "before_uid",
        "before_sp_id",
        "before_sso_id",
        "after_uid",
        "after_sp_id",
        "after_sso_id",
    )
    if target is not None and target.isdecimal() and int(target) > 0:
        return str(int(target))
    raise CapabilityError.from_command(
        family="integrations-identity.v1",
        command="SsoCloudSetCommand",
        reason=(
            "keeper-integrations-identity.v1 sso_providers update/delete requires a positive "
            "numeric sp_id / keeper_uid; refusing name fallback"
        ),
        uid_ref=change.uid_ref or "",
        resource_type=change.resource_type,
        next_action="refresh sso-cloud discovery and set numeric keeper_uid before update/delete",
    )


def _email_config_target_uid(change: Change) -> str:
    target = _consistent_uid(
        {
            "planned_uid": change.keeper_uid,
            "before_uid": (change.before or {}).get("keeper_uid"),
            "before_rec": (change.before or {}).get("record_uid"),
            "after_uid": (change.after or {}).get("keeper_uid"),
            "after_rec": (change.after or {}).get("record_uid"),
        },
        "planned_uid",
        "before_uid",
        "before_rec",
        "after_uid",
        "after_rec",
    )
    if target is not None and _CANONICAL_RECORD_UID_RE.fullmatch(target.strip()):
        return target.strip()
    raise CapabilityError.from_command(
        family="integrations-identity.v1",
        command="EmailConfigDeleteCommand",
        reason=(
            "keeper-integrations-identity.v1 outbound_email update/delete requires a canonical "
            "22-character Keeper record UID (keeper_uid); refusing name fallback"
        ),
        uid_ref=change.uid_ref or "",
        resource_type=change.resource_type,
        next_action="re-plan with the canonical 22-character email-config record UID",
    )


def _sso_settings_from_payload(payload: Mapping[str, Any]) -> list[str]:
    settings: list[str] = []
    entity_id = _string_or_none(payload.get("entity_id"))
    if entity_id is not None:
        settings.append(f"sso_idp_entity_id={entity_id}")
    return settings


def _sso_idp_type(payload: Mapping[str, Any]) -> str:
    raw = str(payload.get("idp_type") or "generic").strip().lower()
    return raw or "generic"


def _resolve_sso_metadata_path(
    change: Change,
    metadata_url: str,
    *,
    manifest_dir: Path | None = None,
) -> tuple[Path, bool]:
    parsed = urlparse(metadata_url)
    if parsed.scheme in {"http", "https"}:
        try:
            # `metadata_url` is manifest content, so it is only semi-trusted and
            # may arrive via a pull request. Require TLS and refuse internal
            # targets: the response body is uploaded into the tenant as SSO
            # metadata, which makes a loopback/RFC1918 fetch a semi-blind SSRF
            # with an exfiltration sink from inside the CI network boundary.
            validate_outbound_url(
                metadata_url,
                allow_http=False,
                allow_localhost=False,
                allow_private_targets=False,
                context="keeper-integrations-identity.v1 sso-cloud metadata_url",
                allowed_schemes=frozenset({"https"}),
            )
            safe_url = require_safe_url(
                metadata_url,
                context="keeper-integrations-identity.v1 sso-cloud metadata_url",
                allowed_schemes=frozenset({"https"}),
                allow_private_targets=False,
            )
            request = Request(safe_url, headers={"User-Agent": "keeper-manifest"})
            with safe_urlopen(
                request, timeout=20, max_response_bytes=5 * 1024 * 1024 + 1
            ) as response:
                data = response.read(5 * 1024 * 1024 + 1)
            if len(data) > 5 * 1024 * 1024:
                raise CapabilityError.from_command(
                    family="integrations-identity.v1",
                    command="SsoCloudUploadMetadataCommand",
                    reason=(
                        "keeper-integrations-identity.v1 sso-cloud metadata download exceeded "
                        "5 MiB limit"
                    ),
                    uid_ref=change.uid_ref or "",
                    resource_type=change.resource_type,
                    next_action="host smaller metadata at metadata_url or use a local file path",
                )
        except CapabilityError:
            raise
        except (URLError, OSError, ValueError) as exc:
            raise CapabilityError.from_command(
                family="integrations-identity.v1",
                command="SsoCloudUploadMetadataCommand",
                reason=(
                    "keeper-integrations-identity.v1 sso-cloud metadata download failed: "
                    f"{type(exc).__name__}"
                ),
                uid_ref=change.uid_ref or "",
                resource_type=change.resource_type,
                next_action="use a reachable public https:// metadata_url or a workspace-relative file path",
            ) from None
        handle = tempfile.NamedTemporaryFile(delete=False, suffix=".xml")
        tmp_path = Path(handle.name)
        try:
            handle.write(data)
            handle.flush()
            handle.close()
        except BaseException:
            try:
                handle.close()
            except OSError:
                pass
            try:
                with km_fs.WorkspaceRoot(tmp_path.parent, label="SSO metadata temp") as tmp_root:
                    km_fs.unlink_if_exists(tmp_root, tmp_path.name, label="SSO metadata temp")
            except (OSError, ValueError):
                pass
            raise
        return tmp_path, True

    if parsed.scheme:
        raise CapabilityError.from_command(
            family="integrations-identity.v1",
            command="SsoCloudUploadMetadataCommand",
            reason=f"unsupported sso-cloud metadata_url scheme {parsed.scheme!r}; use https:// or a relative file path",
            uid_ref=change.uid_ref or "",
            resource_type=change.resource_type,
            next_action="set metadata_url to an https:// URL or a symlink-free path inside the manifest directory",
        )

    base_dir = (manifest_dir if manifest_dir is not None else Path.cwd()).expanduser().resolve()
    try:
        path = confined_path(metadata_url, base_dir, label="SSO metadata path")
    except ValueError as exc:
        raise CapabilityError.from_command(
            family="integrations-identity.v1",
            command="SsoCloudUploadMetadataCommand",
            reason=str(exc),
            uid_ref=change.uid_ref or "",
            resource_type=change.resource_type,
            next_action="use a relative metadata path inside the manifest directory or an https:// URL",
        ) from None

    # Walk every component from base_dir without following symlinks so a symlink
    # inside the manifest directory cannot redirect --idp-metadata-file outside it.
    raw_rel = Path(os.fspath(metadata_url))
    cursor = base_dir
    for part in raw_rel.parts:
        if part in ("", "."):
            continue
        cursor = cursor / part
        if is_symlink_or_junction(cursor):
            raise CapabilityError.from_command(
                family="integrations-identity.v1",
                command="SsoCloudUploadMetadataCommand",
                reason=f"refusing symbolic link in SSO metadata path: {metadata_url}",
                uid_ref=change.uid_ref or "",
                resource_type=change.resource_type,
                next_action="replace the symbolic link with a regular XML file inside the manifest directory",
            )
    if is_symlink_or_junction(path) or not path.is_file():
        raise CapabilityError.from_command(
            family="integrations-identity.v1",
            command="SsoCloudUploadMetadataCommand",
            reason=f"keeper-integrations-identity.v1 sso-cloud metadata file not found: {metadata_url}",
            uid_ref=change.uid_ref or "",
            resource_type=change.resource_type,
            next_action="set metadata_url to an existing regular file path inside the manifest directory or an https:// URL",
        )
    return path, False


def _api_key_change(change: Change) -> Change:
    before = _api_key_payload(change.before)
    after = _api_key_payload(change.after)
    return replace(
        change,
        resource_type="enterprise_api_key",
        before=before,
        after=after,
    )


def _api_key_payload(payload: Mapping[str, Any]) -> dict[str, Any]:
    out = dict(payload or {})
    if not out:
        return out
    out.setdefault("roles", [{"name": "SIEM", "action": "read"}])
    out.setdefault("expires", _expiry_days_to_expires(out.get("expiry_days")))
    return {
        "uid_ref": out.get("uid_ref"),
        "keeper_uid": out.get("keeper_uid"),
        "name": out.get("name"),
        "roles": out.get("roles"),
        "expires": out.get("expires"),
    }


def _expiry_days_to_expires(value: Any) -> str:
    try:
        days = int(value)
    except (TypeError, ValueError):
        return "never"
    if days <= 1:
        return "24h"
    if days <= 7:
        return "7d"
    if days <= 30:
        return "30d"
    if days <= 365:
        return "1y"
    return "never"


def _normalise_command_rows(result: Any, *, headers: Sequence[str]) -> list[dict[str, Any]]:
    parsed = _json_value(result)
    if isinstance(parsed, Mapping):
        for key in (
            "audit_alerts",
            "alerts",
            "api_keys",
            "tokens",
            "scim_endpoints",
            "scim",
            "rows",
            "result",
        ):
            rows = parsed.get(key)
            if isinstance(rows, Mapping):
                return [_normalise_command_row(row, headers=headers) for row in rows.values()]
            if isinstance(rows, Sequence) and not isinstance(rows, str | bytes | bytearray):
                return [_normalise_command_row(row, headers=headers) for row in rows]
        return [_normalise_command_row(row, headers=headers) for row in parsed.values()]
    if isinstance(parsed, Sequence) and not isinstance(parsed, str | bytes | bytearray):
        return [_normalise_command_row(row, headers=headers) for row in parsed]
    return []


def _normalise_command_row(row: Any, *, headers: Sequence[str]) -> dict[str, Any]:
    if isinstance(row, Mapping):
        return {str(key): value for key, value in row.items()}
    if isinstance(row, Sequence) and not isinstance(row, str | bytes | bytearray):
        return {
            headers[index]: value
            for index, value in enumerate(row[: len(headers)])
            if value is not None
        }
    return {}


def _json_value(value: Any) -> Any:
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return []
        try:
            return json.loads(text)
        except ValueError:
            return []
    return value


def _manifest_rows(manifest_source: Any) -> dict[str, list[dict[str, Any]]]:
    if hasattr(manifest_source, "model_dump"):
        raw = manifest_source.model_dump(mode="python", exclude_none=True, by_alias=True)
    elif isinstance(manifest_source, Mapping):
        raw = dict(manifest_source)
    else:
        raw = {}
    out: dict[str, list[dict[str, Any]]] = {}
    for block in (
        "audit_alerts",
        "api_keys",
        "event_routes",
        "scim",
        "domains",
        "automators",
        "sso_providers",
    ):
        rows = raw.get(block) or []
        if isinstance(rows, Sequence) and not isinstance(rows, str | bytes | bytearray):
            out[block] = [dict(row) for row in rows if isinstance(row, Mapping)]
        else:
            out[block] = []
    return out


def _normalise_events_alert_row(
    row: Mapping[str, Any],
    *,
    desired: Mapping[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    name = str(row.get("name") or "")
    desired_row = _find_desired_by_name(
        [*(desired.get("event_routes") or []), *(desired.get("audit_alerts") or [])], name
    )
    out = _live_identity(row, desired_row)
    out.setdefault("uid_ref", str(name or row.get("id") or ""))
    if isinstance(row.get("recipients"), list):
        out["notify_emails"] = sorted(
            str(recipient["email"])
            for recipient in row["recipients"]
            if isinstance(recipient, Mapping) and recipient.get("email")
        )
        webhooks = [
            recipient
            for recipient in row["recipients"]
            if isinstance(recipient, Mapping)
            and recipient.get("name") == name
            and isinstance(recipient.get("webhook"), Mapping)
        ]
        if len(webhooks) == 1:
            out["webhook_url"] = webhooks[0]["webhook"].get("url")
            out["cert_errors"] = (
                "ignore" if webhooks[0]["webhook"].get("allowUnverifiedCertificate") else "enforce"
            )
    out["name"] = name or str(out.get("name") or out.get("uid_ref") or "")
    keeper_uid = _consistent_uid(row, "keeper_uid", "id", "alert_id")
    if keeper_uid is not None:
        out["id"] = str(keeper_uid)
        out["keeper_uid"] = str(keeper_uid)
    event_types = _event_types_from_readback(row.get("event_types", row.get("events")))
    if event_types:
        out["event_types"] = event_types
    if row.get("frequency") not in (None, ""):
        out["frequency"] = str(row["frequency"])
    if row.get("active") is not None:
        out["active"] = _boolish(row["active"])
    for key in ("occurrences", "alerts_sent", "last_sent", "status"):
        if row.get(key) not in (None, ""):
            out[key] = row[key]
    return out


def _normalise_scim_row(
    row: Mapping[str, Any],
    *,
    desired: list[dict[str, Any]],
) -> dict[str, Any]:
    node_id = _string_or_none(row.get("node_id"))
    prefix = _string_or_none(row.get("prefix"))
    desired_row = _find_desired_scim(desired, node_id=node_id, prefix=prefix)
    out = _live_identity(row, desired_row)
    scim_id = _consistent_uid(row, "scim_id", "keeper_uid")
    if scim_id is not None:
        out["scim_id"] = scim_id
        out["keeper_uid"] = scim_id
    if node_id is not None:
        out["node_id"] = node_id
    node_name = _string_or_none(row.get("node_name"))
    if node_name is not None:
        out["node_name"] = node_name
    if prefix is not None:
        out["prefix"] = prefix
    if row.get("unique_groups") is not None:
        out["unique_groups"] = _boolish(row["unique_groups"])
    if row.get("status") not in (None, ""):
        out["status"] = row["status"]
    if row.get("last_synced") is not None:
        out["last_synced"] = row["last_synced"]
    out.setdefault("uid_ref", str(out.get("name") or scim_id or node_id or ""))
    return out


def _normalise_api_key_row(
    row: Mapping[str, Any],
    *,
    desired: list[dict[str, Any]],
) -> dict[str, Any]:
    name = str(row.get("name") or "")
    out = _live_identity(row, _find_desired_by_name(desired, name))
    out["name"] = name or str(out.get("name") or out.get("uid_ref") or "")
    token_id = _consistent_uid(
        row,
        "token_id",
        "keeper_uid",
        "enterprisePublicApiTokenId",
        "enterprise_public_api_token_id",
    )
    if token_id is not None:
        out["token_id"] = str(token_id)
        out["keeper_uid"] = str(token_id)
    out.setdefault("uid_ref", str(out.get("name") or out.get("token_id") or ""))
    roles = _roles_from_readback(row.get("roles", row.get("integration", row.get("integrations"))))
    if roles:
        out["roles"] = roles
    for key in ("enterprise_id", "status", "issued_date", "expiration_date"):
        if row.get(key) not in (None, ""):
            out[key] = row[key]
    return out


def _index_rows(
    rows: Sequence[Mapping[str, Any]] | Any,
    *,
    key_fields: Sequence[str],
) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    names: set[str] = set()
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        key = _first_present(row, *key_fields)
        if key in (None, ""):
            continue
        if str(key) in out:
            raise CapabilityError(reason=f"duplicate integration discovery key: {key}")
        name = str(row.get("name") or "").casefold()
        if name:
            if name in names:
                raise CapabilityError(reason=f"ambiguous integration discovery name: {name}")
            names.add(name)
        out[str(key)] = dict(row)
    return out


def _find_desired_by_name(rows: Sequence[Mapping[str, Any]], name: str) -> dict[str, Any] | None:
    needle = name.casefold()
    if not needle:
        return None
    matches = [row for row in rows if str(row.get("name") or "").casefold() == needle]
    if len(matches) > 1:
        raise CapabilityError(reason=f"ambiguous integration name: {name}")
    return dict(matches[0]) if matches else None


def _find_desired_scim(
    rows: Sequence[Mapping[str, Any]],
    *,
    node_id: str | None,
    prefix: str | None,
) -> dict[str, Any] | None:
    matches = [
        row for row in rows if node_id is not None and str(row.get("node_id") or "") == node_id
    ]
    if not matches:
        matches = [
            row
            for row in rows
            if prefix is not None
            and str(row.get("prefix") or "") == prefix
            and (node_id is None or row.get("node_id") in (None, ""))
        ]
    if len(matches) > 1:
        raise CapabilityError(reason="ambiguous SCIM node/prefix identity")
    return dict(matches[0]) if matches else None


def _consistent_uid(row: Mapping[str, Any], *keys: str) -> str | None:
    values = {str(row[key]) for key in keys if row.get(key) not in (None, "")}
    if len(values) > 1:
        raise CapabilityError(reason="integration UID mismatch")
    return next(iter(values), None)


def _live_identity(row: Mapping[str, Any], desired: Mapping[str, Any] | None) -> dict[str, Any]:
    """Correlate a logical reference, never copy desired settings or ownership."""
    desired_ref = (desired or {}).get("uid_ref")
    live_ref = row.get("uid_ref")
    if live_ref and desired_ref and live_ref != desired_ref:
        raise CapabilityError(reason="integration UID mismatch")
    out = {key: row[key] for key in ("marker", "custom", "custom_fields") if key in row}
    if live_ref or desired_ref:
        out["uid_ref"] = live_ref or desired_ref
    return out


def _event_types_from_readback(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [part.strip() for part in value.replace("\n", ",").split(",") if part.strip()]
    if isinstance(value, Sequence) and not isinstance(value, bytes | bytearray):
        return [str(part).strip() for part in value if str(part).strip()]
    return [str(value)]


def _roles_from_readback(value: Any) -> list[dict[str, str]]:
    if value is None:
        return []
    if isinstance(value, str):
        parts: list[Any] = [part.strip() for part in value.split(",") if part.strip()]
    elif isinstance(value, Sequence) and not isinstance(value, bytes | bytearray):
        parts = list(value)
    else:
        parts = [value]
    roles: list[dict[str, str]] = []
    for part in parts:
        if isinstance(part, Mapping):
            name = str(
                part.get("name")
                or part.get("role_name")
                or part.get("apiIntegrationTypeName")
                or part.get("api_integration_type_name")
                or ""
            ).upper()
            action = part.get("action", part.get("actionType", part.get("action_type", "read")))
        else:
            text = str(part)
            name, _, action = text.partition(":")
            name = name.upper()
        if not name:
            continue
        roles.append({"name": name, "action": _role_action_from_readback(action)})
    return sorted(roles, key=lambda item: (item["name"], item["action"]))


def _role_action_from_readback(value: Any) -> str:
    text = str(value or "read").strip().lower()
    if text in {"2", "read_write", "read-write", "readwrite", "rw"}:
        return "read_write"
    return "read"


def _first_present(row: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        value = row.get(key)
        if value not in (None, ""):
            return value
    return None


def _string_or_none(value: Any) -> str | None:
    if value in (None, ""):
        return None
    return str(value)


def _boolish(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() not in {"", "0", "false", "off", "no", "disabled"}
    return bool(value)


def _result_id(result: Any, key: str) -> str:
    if isinstance(result, Mapping):
        value = result.get(key)
        return "" if value in (None, "") else str(value)
    return ""


def _would(change: Change, would: str, kwargs: Mapping[str, Any]) -> ApplyOutcome:
    return outcome(
        change,
        "would_apply",
        {"dry_run": True, "would": would, "kwargs": dict(kwargs)},
    )


def _applied(
    change: Change, action: str, keeper_uid: str, kwargs: Mapping[str, Any]
) -> ApplyOutcome:
    return outcome(
        change,
        action,
        {"dry_run": False, "kwargs": dict(kwargs)},
        keeper_uid=keeper_uid,
    )


def _noop(change: Change, *, dry_run: bool, reason: str) -> ApplyOutcome:
    return noop_outcome(change, {"dry_run": dry_run, "reason": reason})


@contextmanager
def _quiet_sdk_output() -> Iterator[None]:
    """SDK diagnostics may contain generated credentials, including root logs."""
    root = logging.getLogger()
    handlers = root.handlers[:]
    with io.StringIO() as output, io.StringIO() as errors:
        capture = logging.StreamHandler(output)
        root.handlers = [capture]
        try:
            with redirect_stdout(output), redirect_stderr(errors):
                yield
        finally:
            root.handlers = handlers
            capture.close()


def _run_command(
    provider: Any,
    *,
    module_name: str,
    command_name: str,
    kwargs: dict[str, Any],
    change: Change,
    failure_label: str,
    next_action: str,
    before_execute: Callable[[Any], None] | None = None,
) -> Any:
    """Module-level wrapper - kept for test imports (original public surface)."""
    try:
        module = importlib.import_module(module_name)
        command_cls = getattr(module, command_name)
    except (ImportError, AttributeError):
        raise CapabilityError.from_command(
            command=command_name,
            reason=f"{failure_label} requires Commander {module_name}.{command_name}",
            uid_ref=change.uid_ref or "",
            resource_type=change.resource_type,
            next_action=next_action,
        ) from None

    _ensure_keepercommander_version_for_apply()
    started = False

    def _run() -> Any:
        nonlocal started
        params = provider._get_keeper_params()
        if started and change.kind is ChangeKind.CREATE:
            # A new integration object has no durable ownership marker yet. An
            # uncertain CREATE write cannot be replayed in a refreshed session.
            raise CapabilityError(
                reason=f"new {change.resource_type} write cannot be replayed; inspect and re-plan"
            )
        if before_execute is not None:
            before_execute(params)
        started = True
        return command_cls().execute(params, **kwargs)

    try:
        with _quiet_sdk_output():
            return provider._with_keeper_session_refresh(_run)
    except (Exception, SystemExit) as exc:
        raise CapabilityError.from_command(
            command=command_name,
            reason=f"{failure_label} failed: {type(exc).__name__}",
            uid_ref=change.uid_ref or "",
            resource_type=change.resource_type,
            next_action="inspect the native target and re-plan before retrying; verify admin permissions",
        ) from None


def _discover_command_rows(
    provider: Any,
    *,
    module_name: str,
    command_name: str,
    kwargs: dict[str, Any],
    headers: Sequence[str],
) -> list[dict[str, Any]]:
    """Module-level wrapper - kept for test imports (original public surface).

    Delegates to the provider's session machinery so the result is identical
    to calling ``IntegrationsHandler._discover_command_rows`` directly.
    """
    try:
        module = importlib.import_module(module_name)
        command_cls = getattr(module, command_name)
    except (ImportError, AttributeError):
        raise CapabilityError.from_command(
            command=command_name,
            reason=f"Commander discovery command {module_name}.{command_name} is unavailable",
            next_action="upgrade keepercommander or use a provider with discovery support",
        ) from None

    def _run() -> Any:
        return command_cls().execute(provider._get_keeper_params(), **kwargs)

    try:
        with _quiet_sdk_output():
            result = provider._with_keeper_session_refresh(_run)
    except (Exception, SystemExit) as exc:
        raise CapabilityError.from_command(
            command=command_name,
            reason=f"Commander discovery command {module_name}.{command_name} failed: {type(exc).__name__}",
            next_action="verify Commander login, permissions, and command support",
        ) from None
    return _normalise_command_rows(result, headers=headers)
