"""Handler for ``keeper-siem.v1`` Commander audit-alert integration."""

from __future__ import annotations

import importlib
import json as _json
from collections.abc import Callable, Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan

_AUDIT_ALERTS_MODULE = "keepercommander.commands.audit_alerts"
_NEXT_ACTION = "verify Commander session has enterprise audit-alert write permission"

GetKeeperParams = Callable[[], Any]


class SiemHandler:
    """Commander apply/discover for SIEM audit-alert rows."""

    def __init__(self, *, get_keeper_params: GetKeeperParams) -> None:
        self._get_keeper_params = get_keeper_params

    def apply_siem_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply keeper-siem.v1 -- audit-alert SIEM webhook routing."""
        try:
            mod = importlib.import_module(_AUDIT_ALERTS_MODULE)
        except ImportError as exc:
            raise CapabilityError.from_command(
                family="keeper-siem.v1",
                reason="keepercommander audit_alerts module unavailable",
                next_action="upgrade to Commander 18.0.0+",
                exc=exc,
            ) from exc

        params = self._get_keeper_params()
        _ensure_enterprise_loaded(params)
        outcomes: list[ApplyOutcome] = []

        for change in _plan_changes(plan):
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            if change.resource_type == "siem_sink":
                outcomes.extend(self.apply_siem_sink(mod, params, change, dry_run=dry_run))
                continue
            if change.resource_type == "siem_route":
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="noop",
                        details={
                            "reason": (
                                "declaration-only; keeper-siem.v1 route fan-out has no "
                                "Commander verb (use alerts[] or webhook sinks)"
                            )
                        },
                    )
                )
                continue
            if change.resource_type != "siem_alert":
                continue

            if dry_run and change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE):
                outcomes.append(_siem_dry_run_outcome(change))
                continue

            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
                outcomes.extend(self.apply_siem_alert(mod, params, change))
                continue

            if change.kind is ChangeKind.DELETE:
                outcomes.append(self.delete_siem_alert(mod, params, change))

        return outcomes

    def apply_siem_alert(self, mod: Any, params: Any, change: Change) -> list[ApplyOutcome]:
        uid_ref = change.uid_ref or ""
        desired_name = _desired_alert_name(change)

        try:
            existing = _list_existing_alerts(mod, params)
            existing_alert = _find_existing_alert(existing, change, desired_name)
            if change.kind is ChangeKind.CREATE or existing_alert is None:
                keeper_uid = desired_name
                kwargs = _alert_create_kwargs(change, desired_name)
                mod.AuditAlertAdd().execute(params, **kwargs)
                action = "created"
            else:
                keeper_uid = _alert_target(existing_alert)
                kwargs = _alert_update_kwargs(change, keeper_uid)
                mod.AuditAlertEdit().execute(params, **kwargs)
                action = "updated"

            outcomes: list[ApplyOutcome] = [
                ApplyOutcome(uid_ref=uid_ref, keeper_uid=keeper_uid, action=action, details={})
            ]

            for recipient in _recipient_payloads(change):
                endpoint = str(recipient.get("endpoint") or "")
                r_kwargs = _recipient_kwargs(recipient, target=keeper_uid)
                try:
                    mod.AuditAlertRecipients().execute(params, **r_kwargs)
                    outcomes.append(
                        ApplyOutcome(
                            uid_ref=f"{uid_ref}:recipient:{endpoint}",
                            keeper_uid=keeper_uid,
                            action="recipient-added",
                            details={"type": recipient.get("type", "webhook")},
                        )
                    )
                except Exception as exc:  # noqa: BLE001
                    outcomes.append(
                        ApplyOutcome(
                            uid_ref=f"{uid_ref}:recipient:{endpoint}",
                            keeper_uid=keeper_uid,
                            action="recipient-failed",
                            details={"error": str(exc)},
                        )
                    )

            return outcomes
        except CapabilityError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise CapabilityError.from_command(
                family="keeper-siem.v1",
                command="AuditAlertAddCommand",
                reason=f"audit-alert apply failed: {type(exc).__name__}: {exc}",
                next_action=_NEXT_ACTION,
                context={"uid_ref": uid_ref, "name": desired_name},
                exc=exc,
            ) from exc

    def delete_siem_alert(self, mod: Any, params: Any, change: Change) -> ApplyOutcome:
        uid_ref = change.uid_ref or ""
        target = str(change.keeper_uid or change.before.get("name") or uid_ref)
        try:
            mod.AuditAlertDelete().execute(params, target=target, force=True)
        except Exception as exc:  # noqa: BLE001
            raise CapabilityError.from_command(
                family="keeper-siem.v1",
                command="AuditAlertDeleteCommand",
                reason=f"audit-alert delete failed: {type(exc).__name__}: {exc}",
                next_action=_NEXT_ACTION,
                context={"uid_ref": uid_ref, "target": target},
                exc=exc,
            ) from exc
        return ApplyOutcome(uid_ref=uid_ref, keeper_uid=target, action="deleted", details={})

    def apply_siem_sink(
        self,
        mod: Any,
        params: Any,
        change: Change,
        *,
        dry_run: bool,
    ) -> list[ApplyOutcome]:
        """Apply a ``siem_sink`` row through audit-alert when possible."""
        payload = change.before if change.kind is ChangeKind.DELETE else change.after
        sink_type = str(payload.get("type") or "").strip().lower()
        if sink_type != "webhook":
            return [
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid="",
                    action="noop",
                    details={
                        "reason": (
                            f"declaration-only; '{sink_type or 'unknown'}' sink type has no "
                            "Commander push verb (only webhook sinks apply via audit-alert)"
                        )
                    },
                )
            ]

        alert_change = _sink_to_alert_change(change)
        if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
            if dry_run:
                return [_siem_dry_run_outcome(alert_change)]
            return self.apply_siem_alert(mod, params, alert_change)
        if change.kind is ChangeKind.DELETE:
            if dry_run:
                return [_siem_dry_run_outcome(alert_change)]
            return [self.delete_siem_alert(mod, params, alert_change)]
        details: dict[str, Any] = {"reason": change.reason or "no drift"}
        return [
            ApplyOutcome(
                uid_ref=change.uid_ref or "",
                keeper_uid=change.keeper_uid or "",
                action="noop",
                details=details,
            )
        ]

    def discover_siem_alerts(self, manifest_source: Any) -> dict[str, Any]:
        """Return live audit alerts keyed by alert name."""
        try:
            mod = importlib.import_module(_AUDIT_ALERTS_MODULE)
            params = self._get_keeper_params()
            _ensure_enterprise_loaded(params)
            rows = _discover_alert_rows(mod, params, manifest_source)
        except (ImportError, AttributeError) as exc:
            raise CapabilityError.from_command(
                family="keeper-siem.v1",
                reason=f"Commander SIEM discovery is unavailable: {exc}",
                next_action="upgrade keepercommander or use --provider mock for offline planning",
                exc=exc,
            ) from exc
        except Exception as exc:
            raise CapabilityError.from_command(
                family="keeper-siem.v1",
                reason=f"Commander SIEM discovery failed: {type(exc).__name__}: {exc}",
                next_action="verify Commander login and enterprise audit-alert permissions",
                exc=exc,
            ) from exc
        return {str(row.get("name", "")): row for row in rows if row.get("name")}


def _plan_changes(plan: Plan) -> list[Change]:
    ordered = plan.ordered()
    seen = {id(change) for change in ordered}
    return ordered + [change for change in plan.changes if id(change) not in seen]


def _ensure_enterprise_loaded(params: Any) -> None:
    """Warm Commander enterprise state required by audit-alert settings."""
    if getattr(params, "enterprise", None) is not None:
        return
    try:
        api = importlib.import_module("keepercommander.api")
        api.query_enterprise(params)
    except Exception as exc:  # noqa: BLE001
        raise CapabilityError.from_command(
            family="keeper-siem.v1",
            reason=f"Commander enterprise settings are unavailable: {type(exc).__name__}: {exc}",
            next_action=_NEXT_ACTION,
            exc=exc,
        ) from exc


def _sink_to_alert_change(change: Change) -> Change:
    """Translate a webhook ``siem_sink`` change into an audit-alert change."""
    source = change.before if change.kind is ChangeKind.DELETE else change.after
    name = str(source.get("name") or change.title or change.uid_ref or "")
    alert_payload: dict[str, Any] = {"name": name}
    endpoint = source.get("endpoint")
    if endpoint:
        recipient: dict[str, Any] = {"type": "webhook", "endpoint": str(endpoint)}
        alert_payload["recipients"] = [recipient]
    filter_block = source.get("filter")
    if isinstance(filter_block, Mapping):
        events = [str(event) for event in filter_block.get("event_types") or [] if event]
        if events:
            alert_payload["audit_events"] = events
    before_payload = {"name": name} if change.kind in (ChangeKind.UPDATE, ChangeKind.DELETE) else {}
    return Change(
        kind=change.kind,
        uid_ref=change.uid_ref,
        resource_type="siem_alert",
        title=name,
        keeper_uid=change.keeper_uid,
        before=before_payload,
        after=alert_payload,
        reason=change.reason,
        manifest_name=change.manifest_name,
    )


def _siem_dry_run_outcome(change: Change) -> ApplyOutcome:
    name = _desired_alert_name(change)
    return ApplyOutcome(
        uid_ref=change.uid_ref or "",
        keeper_uid=change.keeper_uid or "",
        action="dry-run",
        details={"would": change.kind.value, "name": name},
    )


def _desired_alert_name(change: Change) -> str:
    return str(
        change.after.get("name")
        or change.title
        or change.before.get("name")
        or change.uid_ref
        or ""
    )


def _list_existing_alerts(mod: Any, params: Any) -> list[dict[str, Any]]:
    raw = mod.AuditAlertList().execute(params, format="json") or "[]"
    rows = _json.loads(raw) if isinstance(raw, str) else (raw or [])
    if isinstance(rows, dict):
        rows = rows.get("alerts") or rows.get("rows") or rows.get("result") or []
    if not isinstance(rows, list):
        return []
    return [dict(row) for row in rows if isinstance(row, dict)]


def _find_existing_alert(
    rows: list[dict[str, Any]],
    change: Change,
    desired_name: str,
) -> dict[str, Any] | None:
    names = [
        str(name).casefold()
        for name in (change.before.get("name"), desired_name, change.uid_ref)
        if name
    ]
    for row in rows:
        row_name = str(row.get("name") or "").casefold()
        if row_name in names:
            return row
    return None


def _alert_target(row: dict[str, Any]) -> str:
    return str(
        row.get("alertUid") or row.get("alert_uid") or row.get("id") or row.get("name") or ""
    )


def _alert_create_kwargs(change: Change, desired_name: str) -> dict[str, Any]:
    payload = change.after
    kwargs: dict[str, Any] = {
        "name": desired_name,
        "frequency": payload.get("frequency", "1:event"),
        "active": "on" if payload.get("active", True) else "off",
    }
    events = payload.get("audit_events") or []
    if events:
        kwargs["audit_event"] = list(events)
    return kwargs


def _alert_update_kwargs(change: Change, target: str) -> dict[str, Any]:
    payload = change.after
    kwargs: dict[str, Any] = {"target": target}
    if "name" in payload:
        kwargs["name"] = payload["name"]
    if "frequency" in payload:
        kwargs["frequency"] = payload["frequency"]
    if "audit_events" in payload:
        kwargs["audit_event"] = list(payload.get("audit_events") or [])
    if "active" in payload:
        kwargs["active"] = "on" if payload["active"] else "off"
    return kwargs


def _recipient_payloads(change: Change) -> list[dict[str, Any]]:
    if "recipients" not in change.after:
        return []
    recipients = change.after.get("recipients") or []
    return [dict(row) for row in recipients if isinstance(row, dict)]


def _recipient_kwargs(recipient: dict[str, Any], *, target: str) -> dict[str, Any]:
    r_type = recipient.get("type", "webhook")
    endpoint = str(recipient.get("endpoint") or "")
    kwargs: dict[str, Any] = {"target": target, "action": "add"}
    if r_type == "webhook":
        kwargs["webhook"] = endpoint
        if recipient.get("http_body"):
            kwargs["http_body"] = recipient["http_body"]
        if recipient.get("cert_errors"):
            kwargs["cert_errors"] = recipient["cert_errors"]
        if recipient.get("generate_token"):
            kwargs["generate_token"] = True
    elif r_type == "email":
        kwargs["email"] = endpoint
    elif r_type == "phone":
        kwargs["phone"] = endpoint
    return kwargs


def _normalise_live_alert(row: dict[str, Any]) -> dict[str, Any]:
    out = dict(row)
    name = str(out.get("name") or "")
    out.setdefault("uid_ref", name)
    if "id" in out and "keeper_uid" not in out:
        out["keeper_uid"] = str(out["id"])
    return out


def _discover_alert_rows(mod: Any, params: Any, manifest_source: Any) -> list[dict[str, Any]]:
    name_to_uid_ref = _manifest_alert_uid_refs(manifest_source)
    settings_mixin = getattr(mod, "AuditSettingMixin", None)
    if settings_mixin is None:
        return [
            _normalise_live_alert_with_manifest_uid(row, name_to_uid_ref)
            for row in _list_existing_alerts(mod, params)
        ]

    settings = settings_mixin.load_settings(params, reload=True) or {}
    alert_rows = settings.get("AuditAlertFilter") or []
    if not isinstance(alert_rows, list):
        return []
    contexts = {
        row.get("id"): row
        for row in settings.get("AuditAlertContext") or []
        if isinstance(row, dict)
    }
    event_lookup = {event_id: name for event_id, name in settings_mixin.EVENT_TYPES or []}
    return [
        _normalise_live_alert_from_settings(
            row,
            context=contexts.get(row.get("id"), {}),
            event_lookup=event_lookup,
            name_to_uid_ref=name_to_uid_ref,
        )
        for row in alert_rows
        if isinstance(row, dict)
    ]


def _manifest_alert_uid_refs(manifest_source: Any) -> dict[str, str]:
    if hasattr(manifest_source, "model_dump"):
        data = manifest_source.model_dump(mode="python", exclude_none=True, by_alias=True)
    elif isinstance(manifest_source, Mapping):
        data = manifest_source
    else:
        data = {}
    result: dict[str, str] = {}
    for row in data.get("alerts") or []:
        if not isinstance(row, Mapping):
            continue
        name = row.get("name")
        uid_ref = row.get("uid_ref")
        if name and uid_ref:
            result[str(name)] = str(uid_ref)
    return result


def _normalise_live_alert_with_manifest_uid(
    row: dict[str, Any],
    name_to_uid_ref: dict[str, str],
) -> dict[str, Any]:
    out = _normalise_live_alert(row)
    name = str(out.get("name") or "")
    if name in name_to_uid_ref:
        out["uid_ref"] = name_to_uid_ref[name]
    return out


def _normalise_live_alert_from_settings(
    row: dict[str, Any],
    *,
    context: dict[str, Any],
    event_lookup: dict[int, str],
    name_to_uid_ref: dict[str, str],
) -> dict[str, Any]:
    name = str(row.get("name") or "")
    alert_id = row.get("id") or row.get("alertUid") or row.get("alert_uid") or name
    return {
        "uid_ref": name_to_uid_ref.get(name, name),
        "keeper_uid": str(alert_id),
        "name": name,
        "frequency": _frequency_to_manifest(row.get("frequency")),
        "audit_events": _audit_events_from_filter(row.get("filter"), event_lookup),
        "active": context.get("disabled") is not True,
        "recipients": _recipients_from_alert(row.get("recipients")),
    }


def _frequency_to_manifest(frequency: Any) -> str:
    if not isinstance(frequency, Mapping):
        return "1:event"
    period = str(frequency.get("period") or "event")
    if period == "minutes":
        period = "minute"
    count = frequency.get("count")
    if not isinstance(count, int) or count <= 0:
        count = 1
    return f"{count}:{period}"


def _audit_events_from_filter(
    alert_filter: Any,
    event_lookup: dict[int, str],
) -> list[str]:
    if not isinstance(alert_filter, Mapping):
        return []
    events = alert_filter.get("events") or []
    return sorted(
        event_lookup[event_id]
        for event_id in events
        if isinstance(event_id, int) and event_id in event_lookup
    )


def _recipients_from_alert(recipients: Any) -> list[dict[str, Any]]:
    if not isinstance(recipients, list):
        return []
    out: list[dict[str, Any]] = []
    for row in recipients:
        if not isinstance(row, Mapping):
            continue
        if row.get("email"):
            out.append({"type": "email", "endpoint": str(row["email"])})
            continue
        if row.get("phone"):
            country = row.get("phoneCountry") or 1
            out.append({"type": "phone", "endpoint": f"+{country}{row['phone']}"})
            continue
        webhook = row.get("webhook")
        if isinstance(webhook, Mapping) and webhook.get("url"):
            rec = {
                "type": "webhook",
                "endpoint": str(webhook["url"]),
                "cert_errors": "ignore"
                if webhook.get("allowUnverifiedCertificate") is True
                else "enforce",
            }
            if webhook.get("template"):
                rec["http_body"] = str(webhook["template"])
            out.append(rec)
    return out


__all__ = [
    "SiemHandler",
    "_AUDIT_ALERTS_MODULE",
    "_NEXT_ACTION",
    "_alert_create_kwargs",
    "_alert_target",
    "_alert_update_kwargs",
    "_audit_events_from_filter",
    "_desired_alert_name",
    "_discover_alert_rows",
    "_ensure_enterprise_loaded",
    "_find_existing_alert",
    "_frequency_to_manifest",
    "_list_existing_alerts",
    "_manifest_alert_uid_refs",
    "_normalise_live_alert",
    "_normalise_live_alert_from_settings",
    "_normalise_live_alert_with_manifest_uid",
    "_plan_changes",
    "_recipient_kwargs",
    "_recipient_payloads",
    "_recipients_from_alert",
    "_siem_dry_run_outcome",
    "_sink_to_alert_change",
    "importlib",
]
