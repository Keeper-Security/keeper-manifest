"""Mixin — keeper-integrations-* Commander apply wiring."""

from __future__ import annotations

import importlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import replace
from typing import TYPE_CHECKING, Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_keepercommander_version_for_apply,
)

if TYPE_CHECKING:
    pass

_AUDIT_ALERTS_MODULE = "keepercommander.commands.audit_alerts"
_SCIM_MODULE = "keepercommander.commands.scim"
_DOMAIN_MODULE = "keepercommander.commands.domain_management.domain_commands"
_AUTOMATOR_MODULE = "keepercommander.commands.automator"
_API_KEYS_MODULE = "keepercommander.commands.enterprise_api_keys"


class _IntegrationsMixin:
    """Commander plan apply for integrations event/identity families."""

    if TYPE_CHECKING:

        def _get_keeper_params(self) -> Any: ...
        def _with_keeper_session_refresh(self, fn: Any, *a: Any, **kw: Any) -> Any: ...
        def _apply_enterprise_api_key_create(
            self, change: Change, *, dry_run: bool
        ) -> ApplyOutcome: ...
        def _apply_enterprise_api_key_delete(
            self, change: Change, *, dry_run: bool
        ) -> ApplyOutcome: ...

    def discover_events_configuration(self, manifest_source: Any) -> dict[str, Any]:
        """Return live integrations-events state: audit-alert routes + API keys."""
        alert_rows = _discover_command_rows(
            self,
            module_name=_AUDIT_ALERTS_MODULE,
            command_name="AuditAlertList",
            kwargs={"format": "json"},
            headers=(
                "id",
                "name",
                "events",
                "frequency",
                "occurrences",
                "alerts_sent",
                "last_sent",
                "active",
            ),
        )
        api_key_rows = _discover_command_rows(
            self,
            module_name=_API_KEYS_MODULE,
            command_name="ApiKeyListCommand",
            kwargs={"format": "json"},
            headers=(
                "enterprise_id",
                "name",
                "status",
                "issued_date",
                "expiration_date",
                "integration",
            ),
        )
        desired = _manifest_rows(manifest_source)
        return {
            "audit_alerts": _index_rows(
                (_normalise_events_alert_row(row, desired=desired) for row in alert_rows),
                key_fields=("name", "id", "uid_ref"),
            ),
            "api_keys": _index_rows(
                (
                    _normalise_api_key_row(row, desired=desired.get("api_keys") or [])
                    for row in api_key_rows
                ),
                key_fields=("token_id", "keeper_uid", "name", "uid_ref"),
            ),
        }

    def discover_identity_configuration(self, manifest_source: Any) -> dict[str, Any]:
        """Return live integrations-identity state: SCIM endpoints + API keys."""
        scim_rows = _discover_command_rows(
            self,
            module_name=_SCIM_MODULE,
            command_name="ScimListCommand",
            kwargs={"format": "json"},
            headers=("scim_id", "node_name", "node_id", "prefix", "status", "last_synced"),
        )
        api_key_rows = _discover_command_rows(
            self,
            module_name=_API_KEYS_MODULE,
            command_name="ApiKeyListCommand",
            kwargs={"format": "json"},
            headers=(
                "enterprise_id",
                "name",
                "status",
                "issued_date",
                "expiration_date",
                "integration",
            ),
        )
        desired = _manifest_rows(manifest_source)
        return {
            "scim_endpoints": _index_rows(
                (_normalise_scim_row(row, desired=desired.get("scim") or []) for row in scim_rows),
                key_fields=("scim_id", "keeper_uid", "node_id", "uid_ref"),
            ),
            "api_keys": _index_rows(
                (
                    _normalise_api_key_row(row, desired=desired.get("api_keys") or [])
                    for row in api_key_rows
                ),
                key_fields=("token_id", "keeper_uid", "name", "uid_ref"),
            ),
        }

    def apply_events_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply event routes via audit-alert and API keys via Enterprise Public API."""
        outcomes: list[ApplyOutcome] = []
        for change in _plan_changes(plan):
            base = _basic_outcome(change, dry_run=dry_run)
            if base is not None:
                outcomes.append(base)
                continue
            if change.resource_type == "events_event_route":
                outcomes.append(self._apply_event_route(change, dry_run=dry_run))
                continue
            if change.resource_type == "events_audit_alert":
                outcomes.append(self._apply_events_audit_alert(change, dry_run=dry_run))
                continue
            if change.resource_type == "events_api_key":
                outcomes.append(self._apply_integration_api_key(change, dry_run=dry_run))
                continue
            outcomes.append(
                _noop(change, dry_run=dry_run, reason="events object is declaration-only")
            )
        return outcomes

    def apply_identity_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply identity integrations via domain, SCIM, API key, and Automator commands."""
        outcomes: list[ApplyOutcome] = []
        for change in _plan_changes(plan):
            base = _basic_outcome(change, dry_run=dry_run)
            if base is not None:
                outcomes.append(base)
                continue
            if change.resource_type == "identity_domain":
                outcomes.append(self._apply_identity_domain(change, dry_run=dry_run))
                continue
            if change.resource_type == "identity_scim":
                outcomes.append(self._apply_identity_scim(change, dry_run=dry_run))
                continue
            if change.resource_type == "identity_api_key":
                outcomes.append(self._apply_integration_api_key(change, dry_run=dry_run))
                continue
            if change.resource_type == "identity_automator":
                outcomes.append(self._apply_identity_automator(change, dry_run=dry_run))
                continue
            outcomes.append(
                _noop(change, dry_run=dry_run, reason="identity object is declaration-only")
            )
        return outcomes

    def _apply_event_route(self, change: Change, *, dry_run: bool) -> ApplyOutcome:
        payload = _payload_for(change)
        alert_name = _alert_name(change, payload)
        if change.kind is ChangeKind.DELETE:
            kwargs = {"target": alert_name, "force": True}
            if dry_run:
                return _would(change, "audit_alert_delete", kwargs)
            _run_command(
                self,
                module_name=_AUDIT_ALERTS_MODULE,
                command_name="AuditAlertDelete",
                kwargs=kwargs,
                change=change,
                failure_label="keeper-integrations-events.v1 audit-alert delete",
                next_action="upgrade keepercommander to a version that ships audit-alert commands",
            )
            return _applied(change, "delete", alert_name, kwargs)

        kwargs = _audit_alert_kwargs(change, payload)
        command_name = "AuditAlertAdd" if change.kind is ChangeKind.CREATE else "AuditAlertEdit"
        if command_name == "AuditAlertEdit":
            kwargs["target"] = alert_name
            kwargs.pop("name", None)
        if dry_run:
            return _would(
                change,
                "audit_alert_add" if change.kind is ChangeKind.CREATE else "audit_alert_edit",
                kwargs,
            )
        _run_command(
            self,
            module_name=_AUDIT_ALERTS_MODULE,
            command_name=command_name,
            kwargs=kwargs,
            change=change,
            failure_label="keeper-integrations-events.v1 audit-alert apply",
            next_action="upgrade keepercommander to a version that ships audit-alert commands",
        )
        if change.kind is ChangeKind.CREATE:
            recip_kwargs = {
                "target": alert_name,
                "action": "add",
                "name": alert_name,
                "webhook": str(payload.get("webhook_url") or ""),
                "cert_errors": str(payload.get("cert_errors") or "enforce"),
            }
            _run_command(
                self,
                module_name=_AUDIT_ALERTS_MODULE,
                command_name="AuditAlertRecipients",
                kwargs=recip_kwargs,
                change=change,
                failure_label="keeper-integrations-events.v1 recipient add",
                next_action="upgrade keepercommander to a version that ships audit-alert commands",
            )
        return _applied(
            change, "create" if change.kind is ChangeKind.CREATE else "update", alert_name, kwargs
        )

    def _apply_events_audit_alert(self, change: Change, *, dry_run: bool) -> ApplyOutcome:
        payload = _payload_for(change)
        alert_name = _alert_name(change, payload)
        if change.kind is ChangeKind.DELETE:
            kwargs = {"target": alert_name, "force": True}
            if dry_run:
                return _would(change, "audit_alert_delete", kwargs)
            _run_command(
                self,
                module_name=_AUDIT_ALERTS_MODULE,
                command_name="AuditAlertDelete",
                kwargs=kwargs,
                change=change,
                failure_label="keeper-integrations-events.v1 audit-alert delete",
                next_action="upgrade keepercommander to a version that ships audit-alert commands",
            )
            return _applied(change, "delete", alert_name, kwargs)

        kwargs = {
            "name": alert_name,
            "frequency": "1:event",
            "audit_event": list(payload.get("event_types") or []),
            "active": "on",
        }
        command_name = "AuditAlertAdd" if change.kind is ChangeKind.CREATE else "AuditAlertEdit"
        if command_name == "AuditAlertEdit":
            kwargs["target"] = alert_name
            kwargs.pop("name", None)
        if dry_run:
            return _would(
                change,
                "audit_alert_add" if change.kind is ChangeKind.CREATE else "audit_alert_edit",
                kwargs,
            )
        _run_command(
            self,
            module_name=_AUDIT_ALERTS_MODULE,
            command_name=command_name,
            kwargs=kwargs,
            change=change,
            failure_label="keeper-integrations-events.v1 audit-alert apply",
            next_action="upgrade keepercommander to a version that ships audit-alert commands",
        )
        if change.kind is ChangeKind.CREATE:
            for email in payload.get("notify_emails") or []:
                recip_kwargs = {
                    "target": alert_name,
                    "action": "add",
                    "name": str(email),
                    "email": str(email),
                }
                _run_command(
                    self,
                    module_name=_AUDIT_ALERTS_MODULE,
                    command_name="AuditAlertRecipients",
                    kwargs=recip_kwargs,
                    change=change,
                    failure_label="keeper-integrations-events.v1 recipient add",
                    next_action="upgrade keepercommander to a version that ships audit-alert commands",
                )
        return _applied(
            change, "create" if change.kind is ChangeKind.CREATE else "update", alert_name, kwargs
        )

    def _apply_identity_domain(self, change: Change, *, dry_run: bool) -> ApplyOutcome:
        payload = _payload_for(change)
        domain = str(payload.get("name") or change.uid_ref or change.title)
        if change.kind is ChangeKind.DELETE:
            kwargs = {"action": "delete", "domain": domain, "format": "json", "force": True}
            if dry_run:
                return _would(change, "domain_reserve_delete", kwargs)
            _run_command(
                self,
                module_name=_DOMAIN_MODULE,
                command_name="ReserveDomainCommand",
                kwargs=kwargs,
                change=change,
                failure_label="keeper-integrations-identity.v1 domain delete",
                next_action="upgrade keepercommander to a version that ships domain management commands",
            )
            return _applied(change, "delete", domain, kwargs)

        action = "add" if payload.get("verified") is True else "token"
        kwargs = {"action": action, "domain": domain, "format": "json"}
        if dry_run:
            return _would(change, f"domain_reserve_{action}", kwargs)
        _run_command(
            self,
            module_name=_DOMAIN_MODULE,
            command_name="ReserveDomainCommand",
            kwargs=kwargs,
            change=change,
            failure_label="keeper-integrations-identity.v1 domain reserve",
            next_action="upgrade keepercommander to a version that ships domain management commands",
        )
        return _applied(
            change, "create" if change.kind is ChangeKind.CREATE else "update", domain, kwargs
        )

    def _apply_identity_scim(self, change: Change, *, dry_run: bool) -> ApplyOutcome:
        payload = _payload_for(change)
        if change.kind is ChangeKind.DELETE:
            target = _scim_target(change)
            kwargs = {"target": target, "force": True}
            if dry_run:
                return _would(change, "scim_delete", kwargs)
            _run_command(
                self,
                module_name=_SCIM_MODULE,
                command_name="ScimDeleteCommand",
                kwargs=kwargs,
                change=change,
                failure_label="keeper-integrations-identity.v1 scim delete",
                next_action="upgrade keepercommander to a version that ships scim commands",
            )
            return _applied(change, "delete", target, kwargs)

        if change.kind is ChangeKind.CREATE:
            node = payload.get("node_id")
            if node in (None, ""):
                raise CapabilityError(
                    reason="keeper-integrations-identity.v1 SCIM create requires scim[].node_id",
                    uid_ref=change.uid_ref or "",
                    resource_type=change.resource_type,
                    next_action="set scim[].node_id to a Commander node id or resolvable node name",
                )
            kwargs = {"node": str(node)}
            _add_scim_options(kwargs, payload)
            if dry_run:
                return _would(change, "scim_create", kwargs)
            result = _run_command(
                self,
                module_name=_SCIM_MODULE,
                command_name="ScimCreateCommand",
                kwargs=kwargs,
                change=change,
                failure_label="keeper-integrations-identity.v1 scim create",
                next_action="upgrade keepercommander to a version that ships scim commands",
            )
            keeper_uid = _result_id(result, "scim_id") or str(node)
            return _applied(change, "create", keeper_uid, kwargs)

        target = _scim_target(change)
        kwargs = {"target": target}
        _add_scim_options(kwargs, payload)
        if dry_run:
            return _would(change, "scim_edit", kwargs)
        _run_command(
            self,
            module_name=_SCIM_MODULE,
            command_name="ScimEditCommand",
            kwargs=kwargs,
            change=change,
            failure_label="keeper-integrations-identity.v1 scim edit",
            next_action="upgrade keepercommander to a version that ships scim commands",
        )
        return _applied(change, "update", target, kwargs)

    def _apply_identity_automator(self, change: Change, *, dry_run: bool) -> ApplyOutcome:
        payload = _payload_for(change)
        target = str(change.keeper_uid or payload.get("name") or change.uid_ref or "")
        assert isinstance(target, str)
        if change.kind is ChangeKind.DELETE:
            kwargs = {"target": target, "force": True}
            if dry_run:
                return _would(change, "automator_delete", kwargs)
            _run_command(
                self,
                module_name=_AUTOMATOR_MODULE,
                command_name="AutomatorDeleteCommand",
                kwargs=kwargs,
                change=change,
                failure_label="keeper-integrations-identity.v1 automator delete",
                next_action="upgrade keepercommander to a version that ships automator commands",
            )
            return _applied(change, "delete", target, kwargs)

        if change.kind is ChangeKind.CREATE:
            automator_name = str(payload.get("name") or change.title)
            kwargs = {
                "name": automator_name,
                "node": str(payload["node_id"]),
            }
            if dry_run:
                return _would(change, "automator_create", kwargs)
            _run_command(
                self,
                module_name=_AUTOMATOR_MODULE,
                command_name="AutomatorCreateCommand",
                kwargs=kwargs,
                change=change,
                failure_label="keeper-integrations-identity.v1 automator create",
                next_action="upgrade keepercommander to a version that ships automator commands",
            )
            if payload.get("url") or payload.get("skills"):
                edit_kwargs = _automator_edit_kwargs(target=automator_name, payload=payload)
                _run_command(
                    self,
                    module_name=_AUTOMATOR_MODULE,
                    command_name="AutomatorEditCommand",
                    kwargs=edit_kwargs,
                    change=change,
                    failure_label="keeper-integrations-identity.v1 automator edit",
                    next_action="upgrade keepercommander to a version that ships automator commands",
                )
            return _applied(change, "create", automator_name, kwargs)

        kwargs = _automator_edit_kwargs(target=target, payload=payload)
        if dry_run:
            return _would(change, "automator_edit", kwargs)
        _run_command(
            self,
            module_name=_AUTOMATOR_MODULE,
            command_name="AutomatorEditCommand",
            kwargs=kwargs,
            change=change,
            failure_label="keeper-integrations-identity.v1 automator edit",
            next_action="upgrade keepercommander to a version that ships automator commands",
        )
        return _applied(change, "update", target, kwargs)

    def _apply_integration_api_key(self, change: Change, *, dry_run: bool) -> ApplyOutcome:
        api_change = _api_key_change(change)
        if change.kind is ChangeKind.CREATE:
            return self._apply_enterprise_api_key_create(api_change, dry_run=dry_run)
        if change.kind is ChangeKind.DELETE:
            return self._apply_enterprise_api_key_delete(api_change, dry_run=dry_run)
        raise CapabilityError(
            reason="integration API keys are immutable; revoke and create a replacement",
            uid_ref=change.uid_ref or "",
            resource_type=change.resource_type,
            next_action="remove the existing key with allow_delete=True, then apply the replacement",
        )


def _plan_changes(plan: Plan) -> list[Change]:
    ordered = plan.ordered()
    seen = {id(change) for change in ordered}
    return ordered + [change for change in plan.changes if id(change) not in seen]


def _basic_outcome(change: Change, *, dry_run: bool) -> ApplyOutcome | None:
    if change.kind is ChangeKind.CONFLICT:
        return ApplyOutcome(
            uid_ref=change.uid_ref or "",
            keeper_uid=change.keeper_uid or "",
            action="conflict",
            details={"reason": change.reason or "blocked"},
        )
    if change.kind in (ChangeKind.NOOP, ChangeKind.SKIP):
        details: dict[str, Any] = {"dry_run": dry_run, "skipped": change.kind.value}
        if change.reason:
            details["reason"] = change.reason
        return ApplyOutcome(
            uid_ref=change.uid_ref or "",
            keeper_uid=change.keeper_uid or "",
            action="noop",
            details=details,
        )
    return None


def _payload_for(change: Change) -> dict[str, Any]:
    if change.kind is ChangeKind.DELETE:
        return dict(change.before or {})
    payload = dict(change.after or {})
    for key, value in (change.before or {}).items():
        payload.setdefault(key, value)
    return payload


def _alert_name(change: Change, payload: Mapping[str, Any]) -> str:
    return str(payload.get("name") or change.uid_ref or change.keeper_uid or change.title)


def _audit_alert_kwargs(change: Change, payload: Mapping[str, Any]) -> dict[str, Any]:
    kwargs: dict[str, Any] = {"name": _alert_name(change, payload)}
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
    for value in (
        change.keeper_uid,
        (change.before or {}).get("keeper_uid"),
        (change.before or {}).get("scim_id"),
        (change.after or {}).get("scim_id"),
        change.uid_ref,
    ):
        if value not in (None, ""):
            return str(value)
    raise CapabilityError(
        reason="keeper-integrations-identity.v1 SCIM update/delete requires scim_id or keeper_uid",
        uid_ref=change.uid_ref or "",
        resource_type=change.resource_type,
        next_action="refresh SCIM list output and set keeper_uid before update/delete",
    )


def _automator_edit_kwargs(*, target: str, payload: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "target": target,
        "name": payload.get("name"),
        "url": payload.get("url"),
        "skill": list(payload.get("skills") or []),
    }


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


def _discover_command_rows(
    provider: Any,
    *,
    module_name: str,
    command_name: str,
    kwargs: dict[str, Any],
    headers: Sequence[str],
) -> list[dict[str, Any]]:
    try:
        module = importlib.import_module(module_name)
        command_cls = getattr(module, command_name)
    except (ImportError, AttributeError) as exc:
        raise CapabilityError(
            reason=f"Commander discovery command {module_name}.{command_name} is unavailable: {exc}",
            next_action="upgrade keepercommander or use a provider with discovery support",
        ) from exc

    def _run() -> Any:
        return command_cls().execute(provider._get_keeper_params(), **kwargs)

    try:
        result = provider._with_keeper_session_refresh(_run)
    except CapabilityError:
        raise
    except Exception as exc:
        raise CapabilityError(
            reason=f"Commander discovery command {module_name}.{command_name} failed: {type(exc).__name__}: {exc}",
            next_action="verify Commander login, permissions, and command support",
        ) from exc
    return _normalise_command_rows(result, headers=headers)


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
    desired_row = _find_desired_by_name(desired.get("event_routes") or [], name)
    if desired_row is None:
        desired_row = _find_desired_by_name(desired.get("audit_alerts") or [], name)
    out = dict(desired_row or {})
    out.setdefault("uid_ref", name or str(row.get("id") or ""))
    out["name"] = name or str(out.get("name") or out.get("uid_ref") or "")
    keeper_uid = _first_present(row, "keeper_uid", "id", "alert_id", "alertUid", "alert_uid")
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
    out = dict(desired_row or {})
    scim_id = _string_or_none(_first_present(row, "scim_id", "keeper_uid"))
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
    out = dict(_find_desired_by_name(desired, name) or {})
    out["name"] = name or str(out.get("name") or out.get("uid_ref") or "")
    token_id = _first_present(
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
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        key = _first_present(row, *key_fields)
        if key in (None, ""):
            continue
        out[str(key)] = dict(row)
    return out


def _find_desired_by_name(rows: Sequence[Mapping[str, Any]], name: str) -> dict[str, Any] | None:
    needle = name.casefold()
    if not needle:
        return None
    for row in rows:
        if str(row.get("name") or "").casefold() == needle:
            return dict(row)
    return None


def _find_desired_scim(
    rows: Sequence[Mapping[str, Any]],
    *,
    node_id: str | None,
    prefix: str | None,
) -> dict[str, Any] | None:
    for row in rows:
        if node_id is not None and str(row.get("node_id") or "") == node_id:
            return dict(row)
    for row in rows:
        if prefix is not None and str(row.get("prefix") or "") == prefix:
            return dict(row)
    return None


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


def _run_command(
    provider: Any,
    *,
    module_name: str,
    command_name: str,
    kwargs: dict[str, Any],
    change: Change,
    failure_label: str,
    next_action: str,
) -> Any:
    try:
        module = importlib.import_module(module_name)
        command_cls = getattr(module, command_name)
    except (ImportError, AttributeError) as exc:
        raise CapabilityError(
            reason=f"{failure_label} requires Commander {module_name}.{command_name}",
            uid_ref=change.uid_ref or "",
            resource_type=change.resource_type,
            next_action=next_action,
        ) from exc

    _ensure_keepercommander_version_for_apply()

    def _run() -> Any:
        return command_cls().execute(provider._get_keeper_params(), **kwargs)

    try:
        return provider._with_keeper_session_refresh(_run)
    except CapabilityError:
        raise
    except Exception as exc:
        raise CapabilityError(
            reason=f"{failure_label} failed: {type(exc).__name__}: {exc}",
            uid_ref=change.uid_ref or "",
            resource_type=change.resource_type,
            next_action="verify Commander enterprise admin permissions, then retry",
        ) from exc


def _result_id(result: Any, key: str) -> str:
    if isinstance(result, Mapping):
        value = result.get(key)
        return "" if value in (None, "") else str(value)
    return ""


def _would(change: Change, would: str, kwargs: Mapping[str, Any]) -> ApplyOutcome:
    return ApplyOutcome(
        uid_ref=change.uid_ref or "",
        keeper_uid=change.keeper_uid or "",
        action="would_apply",
        details={"dry_run": True, "would": would, "kwargs": dict(kwargs)},
    )


def _applied(
    change: Change, action: str, keeper_uid: str, kwargs: Mapping[str, Any]
) -> ApplyOutcome:
    return ApplyOutcome(
        uid_ref=change.uid_ref or "",
        keeper_uid=keeper_uid,
        action=action,
        details={"dry_run": False, "kwargs": dict(kwargs)},
    )


def _noop(change: Change, *, dry_run: bool, reason: str) -> ApplyOutcome:
    return ApplyOutcome(
        uid_ref=change.uid_ref or "",
        keeper_uid=change.keeper_uid or "",
        action="noop",
        details={"dry_run": dry_run, "reason": reason},
    )


__all__ = ["_IntegrationsMixin"]
