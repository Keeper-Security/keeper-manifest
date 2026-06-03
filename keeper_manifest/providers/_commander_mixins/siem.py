"""Mixin -- keeper-siem.v1 resource family. Wires audit-alert CRUD."""

from __future__ import annotations

import importlib
import json as _json
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan

if TYPE_CHECKING:
    from keeper_manifest.core.diff import Change


_AUDIT_ALERTS_MODULE = "keepercommander.commands.audit_alerts"
_NEXT_ACTION = "verify Commander session has enterprise audit-alert write permission"


class _SiemMixin:
    if TYPE_CHECKING:

        def _get_keeper_params(self) -> Any: ...

        def _with_keeper_session_refresh(self, fn: Any) -> Any: ...

    def apply_siem_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply keeper-siem.v1 -- audit-alert SIEM webhook routing."""
        try:
            mod = importlib.import_module(_AUDIT_ALERTS_MODULE)
        except ImportError as exc:
            raise CapabilityError(
                reason="keepercommander audit_alerts module unavailable",
                next_action="upgrade to Commander 18.0.0+",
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
            if change.resource_type in {"siem_sink", "siem_route"}:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="noop",
                        details={
                            "reason": (
                                "declaration-only; keeper-siem.v1 live apply is limited "
                                "to audit-alert rows"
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
                outcomes.extend(self._apply_siem_alert(mod, params, change))
                continue

            if change.kind is ChangeKind.DELETE:
                outcomes.append(self._delete_siem_alert(mod, params, change))

        return outcomes

    def _apply_siem_alert(self, mod: Any, params: Any, change: Change) -> list[ApplyOutcome]:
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
            raise CapabilityError(
                reason=f"audit-alert apply failed: {type(exc).__name__}: {exc}",
                next_action=_NEXT_ACTION,
                context={"uid_ref": uid_ref, "name": desired_name},
            ) from exc

    def _delete_siem_alert(self, mod: Any, params: Any, change: Change) -> ApplyOutcome:
        uid_ref = change.uid_ref or ""
        target = str(change.keeper_uid or change.before.get("name") or uid_ref)
        try:
            mod.AuditAlertDelete().execute(params, target=target, force=True)
        except Exception as exc:  # noqa: BLE001
            raise CapabilityError(
                reason=f"audit-alert delete failed: {type(exc).__name__}: {exc}",
                next_action=_NEXT_ACTION,
                context={"uid_ref": uid_ref, "target": target},
            ) from exc
        return ApplyOutcome(uid_ref=uid_ref, keeper_uid=target, action="deleted", details={})

    def discover_siem_alerts(self, manifest_source: Any) -> dict[str, Any]:
        """Return live audit alerts keyed by alert name."""
        try:
            mod = importlib.import_module(_AUDIT_ALERTS_MODULE)
            params = self._get_keeper_params()
            _ensure_enterprise_loaded(params)
            rows = _discover_alert_rows(mod, params, manifest_source)
        except (ImportError, AttributeError) as exc:
            raise CapabilityError(
                reason=f"Commander SIEM discovery is unavailable: {exc}",
                next_action="upgrade keepercommander or use --provider mock for offline planning",
            ) from exc
        except Exception as exc:
            raise CapabilityError(
                reason=f"Commander SIEM discovery failed: {type(exc).__name__}: {exc}",
                next_action="verify Commander login and enterprise audit-alert permissions",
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
        raise CapabilityError(
            reason=f"Commander enterprise settings are unavailable: {type(exc).__name__}: {exc}",
            next_action=_NEXT_ACTION,
        ) from exc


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
