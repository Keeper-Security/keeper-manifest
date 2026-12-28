"""Handler for ``keeper-siem.v1`` Commander audit-alert integration."""

from __future__ import annotations

import importlib
import io
import json as _json
import logging
from collections.abc import Callable, Mapping
from contextlib import redirect_stderr, redirect_stdout
from typing import Any

from keeper_manifest.core.boundaries.identity import index_unique_by_key
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.integrations.models_siem import normalise_native_alert_id
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.outcome_helpers import (
    noop_outcome,
    reason_conflict_outcome,
)
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.redact import redact_command_output
from keeper_manifest.providers._commander_facade import import_commander_module

_AUDIT_ALERTS_MODULE = "keepercommander.commands.audit_alerts"
_NEXT_ACTION = "verify Commander session has enterprise audit-alert write permission"

GetKeeperParams = Callable[[], Any]


class SiemHandler:
    """Commander apply/discover for SIEM audit-alert rows.

    Native numeric alert IDs bind identity, not ownership. Writes still require
    the authenticated principal's enterprise audit-alert permission.
    """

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
        ordered_changes = _plan_changes(plan)
        for change in ordered_changes:
            _preflight_validate_siem_change(change)
        outcomes: list[ApplyOutcome] = []

        for change in ordered_changes:
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(reason_conflict_outcome(change))
                continue
            if change.resource_type == "siem_sink":
                outcomes.extend(self.apply_siem_sink(mod, params, change, dry_run=dry_run))
                continue
            if change.resource_type == "siem_route":
                outcomes.append(
                    noop_outcome(
                        change,
                        {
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
        _require_explicit_alert_pin(change)
        uid_ref = change.uid_ref or ""
        desired_name = _desired_alert_name(change)

        command_name = "AuditAlertAdd"
        try:
            existing = _list_existing_alerts(mod, params)
            if change.kind is ChangeKind.CREATE:
                if _alerts_named(existing, desired_name):
                    raise ValueError("audit-alert name already exists; re-plan before creating")
                kwargs = _alert_create_kwargs(change, desired_name)
                _run_siem_command(
                    "AuditAlertAdd", lambda: mod.AuditAlertAdd().execute(params, **kwargs)
                )
                created = _alerts_named(_list_existing_alerts(mod, params), desired_name)
                if len(created) != 1 or not _alert_target(created[0]):
                    raise ValueError(
                        "audit-alert created but native ID readback is missing or ambiguous; "
                        "inspect and re-plan before retrying"
                    )
                keeper_uid = _alert_target(created[0])
                if any(_alert_target(row) == keeper_uid for row in existing):
                    raise ValueError(
                        "audit-alert create readback returned a pre-existing native ID"
                    )
                action = "created"
            else:
                command_name = "AuditAlertEdit"
                existing_alert = _find_existing_alert(existing, change, desired_name)
                if existing_alert is None:
                    raise ValueError(
                        "planned audit-alert no longer exists; re-plan before updating"
                    )
                keeper_uid = _alert_target(existing_alert)
                if not keeper_uid:
                    raise ValueError(
                        "planned audit-alert has no native ID; re-plan before updating"
                    )
                if "name" in change.after and any(
                    _alert_target(row) != keeper_uid
                    for row in _alerts_named(existing, desired_name)
                ):
                    raise ValueError("audit-alert rename would collide with an existing name")
                kwargs = _alert_update_kwargs(change, keeper_uid)
                _run_siem_command(
                    "AuditAlertEdit", lambda: mod.AuditAlertEdit().execute(params, **kwargs)
                )
                action = "updated"

            outcomes: list[ApplyOutcome] = [
                ApplyOutcome(uid_ref=uid_ref, keeper_uid=keeper_uid, action=action, details={})
            ]

            recipients_to_add = _recipient_payloads(change)
            if change.kind is ChangeKind.UPDATE and "recipients" in change.after:
                existing_row = existing_alert if change.kind is ChangeKind.UPDATE else {}
                live_raw_recipients, send_to_originator = _load_live_alert_recipient_rows(
                    mod,
                    params,
                    keeper_uid,
                    existing_row or {},
                )
                if send_to_originator:
                    raise ValueError(
                        "audit-alert has sendToOriginator ('*') enabled; "
                        "unsupported recipient state cannot be reconciled"
                    )
                if live_raw_recipients is None:
                    if not recipients_to_add or (change.before or {}).get("recipients"):
                        raise ValueError(
                            "cannot remove or replace SIEM recipients without authoritative "
                            "AuditSettingMixin recipient readback"
                        )
                else:
                    ids_to_remove, recipients_to_add = _plan_recipient_reconciliation(
                        live_raw_recipients,
                        recipients_to_add,
                    )
                    for remove_id in ids_to_remove:

                        def _delete_recipient(rid: int = remove_id) -> Any:
                            return mod.AuditAlertRecipients().execute(
                                params,
                                target=keeper_uid,
                                action="delete",
                                recipient=str(rid),
                            )

                        _run_siem_command(
                            "AuditAlertRecipients",
                            _delete_recipient,
                        )
                        outcomes.append(
                            ApplyOutcome(
                                uid_ref=f"{uid_ref}:recipient:removed:{remove_id}",
                                keeper_uid=keeper_uid,
                                action="recipient-removed",
                                details={"recipient_id": str(remove_id)},
                            )
                        )

            for index, recipient in enumerate(recipients_to_add, start=1):
                endpoint = str(recipient.get("endpoint") or "")
                r_kwargs = _recipient_kwargs(recipient, target=keeper_uid, change=change)

                def _add_recipient(r_kw: dict[str, Any] = r_kwargs) -> Any:
                    return mod.AuditAlertRecipients().execute(params, **r_kw)

                try:
                    _run_siem_command(
                        "AuditAlertRecipients",
                        _add_recipient,
                    )
                    outcomes.append(
                        ApplyOutcome(
                            uid_ref=f"{uid_ref}:recipient:{index}",
                            keeper_uid=keeper_uid,
                            action="recipient-added",
                            details={"type": recipient.get("type", "webhook")},
                        )
                    )
                except Exception as exc:  # noqa: BLE001
                    outcomes.append(
                        ApplyOutcome(
                            uid_ref=f"{uid_ref}:recipient:{index}",
                            keeper_uid=keeper_uid,
                            action="recipient-failed",
                            details={
                                "error": redact_command_output(
                                    "AuditAlertRecipients", str(exc), extra_secrets=[endpoint]
                                )
                            },
                        )
                    )

            return outcomes
        except CapabilityError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise CapabilityError.from_command(
                family="keeper-siem.v1",
                command=command_name,
                reason=f"audit-alert apply failed: {type(exc).__name__}: {exc}",
                next_action=_NEXT_ACTION,
                context={"uid_ref": uid_ref, "name": desired_name},
                exc=exc,
            ) from exc

    def delete_siem_alert(self, mod: Any, params: Any, change: Change) -> ApplyOutcome:
        _require_explicit_alert_pin(change)
        uid_ref = change.uid_ref or ""
        target = str(change.keeper_uid or "")
        try:
            if not target:
                raise ValueError("audit-alert delete requires a planned native ID")
            if _find_existing_alert(_list_existing_alerts(mod, params), change, "") is None:
                raise ValueError("planned audit-alert no longer exists; re-plan before deleting")
            _run_siem_command(
                "AuditAlertDelete",
                lambda: mod.AuditAlertDelete().execute(params, target=target, force=True),
            )
        except Exception as exc:  # noqa: BLE001
            raise CapabilityError.from_command(
                family="keeper-siem.v1",
                command="AuditAlertDelete",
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
                noop_outcome(
                    change,
                    {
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
        return [noop_outcome(change, {"reason": change.reason or "no drift"})]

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
        return index_unique_by_key(
            rows,
            key=lambda row: str(row.get("name") or ""),
            entity_label="SIEM audit alert",
            hint="deduplicate alert names in Keeper before running apply",
            error_factory=lambda msg: CapabilityError.from_command(
                family="keeper-siem.v1",
                reason=msg,
                next_action="deduplicate alert names in Keeper before running apply",
            ),
        )


def _plan_changes(plan: Plan) -> list[Change]:
    ordered = plan.ordered()
    seen = {id(change) for change in ordered}
    return ordered + [change for change in plan.changes if id(change) not in seen]


def _run_siem_command(command: str, operation: Callable[[], Any]) -> Any:
    """Keep secret-bearing SDK tables and diagnostics off output/logging sinks."""
    root = logging.getLogger()
    previous_handlers = root.handlers[:]
    with io.StringIO() as output, io.StringIO() as errors:
        # Commander uses print() and root logging; existing handlers can hold
        # the original stderr, so redirect_stderr alone is insufficient.
        capture_handler = logging.StreamHandler(output)
        root.handlers = [capture_handler]
        try:
            with redirect_stdout(output), redirect_stderr(errors):
                try:
                    return operation()
                except (Exception, SystemExit) as exc:
                    # Generated webhook tokens need not be present in our inputs.
                    # Drop diagnostics entirely rather than guessing at redaction.
                    raise CapabilityError.from_command(
                        family="keeper-siem.v1",
                        command=command,
                        reason=f"{command} failed ({type(exc).__name__}); SDK diagnostics suppressed",
                        next_action=_NEXT_ACTION,
                    ) from None
        finally:
            root.handlers = previous_handlers
            capture_handler.close()


def _ensure_enterprise_loaded(params: Any) -> None:
    """Warm Commander enterprise state required by audit-alert settings."""
    if getattr(params, "enterprise", None) is not None:
        return
    try:
        api = import_commander_module("keepercommander.api")
        _run_siem_command("query_enterprise", lambda: api.query_enterprise(params))
    except Exception as exc:  # noqa: BLE001
        raise CapabilityError.from_command(
            family="keeper-siem.v1",
            reason=f"Commander enterprise settings are unavailable: {type(exc).__name__}: {exc}",
            next_action=_NEXT_ACTION,
            exc=exc,
        ) from exc


_FREQUENCY_UNIT_MAP: dict[str, str] = {
    "event": "event",
    "events": "event",
    "e": "event",
    "minute": "minute",
    "minutes": "minute",
    "m": "minute",
    "hour": "hour",
    "hours": "hour",
    "h": "hour",
    "day": "day",
    "days": "day",
    "d": "day",
}
_DEFAULT_SINK_BATCH_SIZE = 500
_DEFAULT_SINK_FLUSH_INTERVAL_SEC = 30


def _siem_refuse(change: Change, reason: str) -> CapabilityError:
    return CapabilityError.from_command(
        family="keeper-siem.v1",
        command="AuditAlertAdd",
        reason=reason,
        uid_ref=change.uid_ref or "",
        resource_type=change.resource_type,
        next_action=(
            "remove unsupported SIEM controls or use declaration-only non-webhook sinks / "
            "--provider mock until Keeper Commander adds native support"
        ),
    )


def _normalise_commander_frequency(raw: Any, *, change: Change | None = None) -> str:
    text = str(raw or "").strip()
    if not text:
        return "1:event"
    if ":" in text:
        count_part, unit_part = text.split(":", 1)
        count_text = count_part.strip()
        unit_text = unit_part.strip().lower()
        if not count_text.isdigit() or int(count_text) <= 0:
            err_msg = (
                f"unsupported SIEM frequency {raw!r}: count must be a positive integer "
                "(expected [N:]event|minute|hour|day)"
            )
            if change is not None:
                raise _siem_refuse(change, err_msg)
            raise CapabilityError(reason=err_msg, next_action=_NEXT_ACTION)
        count = int(count_text)
    else:
        count = 1
        unit_text = text.lower()

    norm_unit = _FREQUENCY_UNIT_MAP.get(unit_text)
    if norm_unit is None:
        err_msg = (
            f"unsupported SIEM frequency {raw!r}: unit {unit_text!r} is not supported by "
            "Commander AuditAlertAdd/AuditAlertEdit (expected [N:]event|minute|hour|day)"
        )
        if change is not None:
            raise _siem_refuse(change, err_msg)
        raise CapabilityError(reason=err_msg, next_action=_NEXT_ACTION)
    return f"{count}:{norm_unit}"


def _collect_event_list(payload: Mapping[str, Any]) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    sources: list[Any] = [
        payload.get("audit_events"),
        payload.get("include_events"),
    ]
    filter_block = payload.get("filter")
    if isinstance(filter_block, Mapping):
        sources.append(filter_block.get("event_types"))
        sources.append(filter_block.get("include_events"))
    for src in sources:
        if not isinstance(src, list | tuple | set):
            continue
        for item in src:
            ev = str(item or "").strip()
            if ev and ev not in seen:
                seen.add(ev)
                ordered.append(ev)
    return ordered


def _preflight_validate_siem_change(change: Change) -> None:
    """Fail closed before any writes when a SIEM change declares unpersisted controls."""
    if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE):
        return
    if change.resource_type not in ("siem_sink", "siem_alert"):
        return

    payload = change.after or {}
    merged = {**(change.before or {}), **payload}
    if change.resource_type == "siem_sink":
        sink_type = str(merged.get("type") or "").strip().lower()
        if sink_type != "webhook":
            # Non-webhook sinks are explicit declaration-only catalogue no-ops.
            return
    _require_explicit_alert_pin(change)
    if change.kind is ChangeKind.DELETE:
        return

    uid_label = change.uid_ref or change.title or change.resource_type

    for auth_key in ("token", "auth_header", "headers"):
        if payload.get(auth_key) not in (None, "", {}, []):
            raise _siem_refuse(
                change,
                f"{uid_label}: custom webhook {auth_key!r} cannot be persisted by Commander "
                "AuditAlertRecipients (only server-generated tokens via generate_token are supported)",
            )

    filter_block = payload.get("filter")
    filter_map = filter_block if isinstance(filter_block, Mapping) else {}

    for sev_key in ("severity", "severity_min"):
        if payload.get(sev_key) not in (None, "") or filter_map.get(sev_key) not in (None, ""):
            raise _siem_refuse(
                change,
                f"{uid_label}: {sev_key!r} filtering is not supported by Commander audit-alert rules",
            )

    if payload.get("exclude_events") or filter_map.get("exclude_events"):
        raise _siem_refuse(
            change,
            f"{uid_label}: 'exclude_events' is not supported by Commander audit-alert rules "
            "(use 'audit_events' / 'include_events' allowlists instead)",
        )

    if payload.get("tls_verify") is False:
        raise _siem_refuse(
            change,
            f"{uid_label}: 'tls_verify=False' is not supported directly; use recipient "
            "'cert_errors: ignore' if unverified TLS certificates must be permitted",
        )
    if payload.get("tls_verify") is True and payload.get("cert_errors") == "ignore":
        raise _siem_refuse(
            change,
            f"{uid_label}: conflicting TLS settings ('tls_verify=True' with 'cert_errors=ignore')",
        )

    if change.resource_type == "siem_sink":
        if "batch_size" in payload and (
            change.kind is ChangeKind.UPDATE or payload["batch_size"] != _DEFAULT_SINK_BATCH_SIZE
        ):
            raise _siem_refuse(
                change,
                f"{uid_label}: custom 'batch_size' ({payload['batch_size']}) cannot be enforced by "
                "Commander audit-alert webhooks",
            )
        if "flush_interval_sec" in payload and (
            change.kind is ChangeKind.UPDATE
            or payload["flush_interval_sec"] != _DEFAULT_SINK_FLUSH_INTERVAL_SEC
        ):
            raise _siem_refuse(
                change,
                f"{uid_label}: custom 'flush_interval_sec' ({payload['flush_interval_sec']}) cannot "
                "be enforced by Commander audit-alert webhooks",
            )
    else:
        if payload.get("batch_size") is not None:
            raise _siem_refuse(
                change,
                f"{uid_label}: 'batch_size' cannot be enforced by Commander audit-alert rules",
            )
        if payload.get("flush_interval_sec") is not None:
            raise _siem_refuse(
                change,
                f"{uid_label}: 'flush_interval_sec' cannot be enforced by Commander audit-alert rules",
            )

    if payload.get("flush_interval_seconds") is not None:
        raise _siem_refuse(
            change,
            f"{uid_label}: 'flush_interval_seconds' cannot be enforced by Commander audit-alert rules",
        )

    if "frequency" in payload and payload["frequency"] is not None:
        _normalise_commander_frequency(payload["frequency"], change=change)

    if "http_body" in payload:
        _validate_siem_http_body(payload.get("http_body"), change=change, uid_label=uid_label)

    recipients = payload.get("recipients")
    if isinstance(recipients, list):
        for rec in recipients:
            if not isinstance(rec, Mapping):
                continue
            if "http_body" in rec:
                _validate_siem_http_body(rec.get("http_body"), change=change, uid_label=uid_label)
            for auth_key in ("token", "auth_header", "headers"):
                if rec.get(auth_key) not in (None, "", {}, []):
                    raise _siem_refuse(
                        change,
                        f"{uid_label}: recipient {auth_key!r} cannot be persisted by Commander "
                        "AuditAlertRecipients",
                    )
            if rec.get("tls_verify") is False:
                raise _siem_refuse(
                    change,
                    f"{uid_label}: recipient 'tls_verify=False' is not supported; use "
                    "'cert_errors: ignore' on the webhook recipient",
                )


def _validate_siem_http_body(
    http_body: Any,
    *,
    change: Change | None = None,
    uid_label: str = "siem_alert",
) -> None:
    """Reject Commander ``@file`` local file-read syntax in webhook ``http_body``."""
    if http_body is None:
        return
    if not isinstance(http_body, str):
        reason = f"{uid_label}: webhook 'http_body' must be a literal string"
        if change is not None:
            raise _siem_refuse(change, reason)
        raise CapabilityError.from_command(
            family="keeper-siem.v1",
            command="AuditAlertRecipients",
            reason=reason,
            next_action=_NEXT_ACTION,
        )
    if http_body.startswith("@") or http_body.lstrip().startswith("@"):
        reason = (
            f"{uid_label}: webhook 'http_body' cannot start with '@'; "
            "Commander local file-reference syntax is forbidden"
        )
        if change is not None:
            raise _siem_refuse(change, reason)
        raise CapabilityError.from_command(
            family="keeper-siem.v1",
            command="AuditAlertRecipients",
            reason=reason,
            next_action="inline the literal webhook body template without a leading '@'",
        )


def _sink_to_alert_change(change: Change) -> Change:
    """Translate a webhook ``siem_sink`` change into an audit-alert change."""
    source = change.before if change.kind is ChangeKind.DELETE else change.after
    name = str(source.get("name") or change.title or change.uid_ref or "")
    uid_label = change.uid_ref or name or change.resource_type
    alert_payload: dict[str, Any] = {}
    if "native_alert_id" in change.after:
        alert_payload["native_alert_id"] = change.after["native_alert_id"]
    if change.kind is ChangeKind.CREATE or "name" in source:
        alert_payload["name"] = name
    if "frequency" in source and source["frequency"] is not None:
        alert_payload["frequency"] = _normalise_commander_frequency(
            source["frequency"], change=change
        )
    if "active" in source and source["active"] is not None:
        alert_payload["active"] = bool(source["active"])
    if "http_body" in source:
        _validate_siem_http_body(source.get("http_body"), change=change, uid_label=uid_label)
    endpoint = source.get("endpoint")
    if endpoint:
        recipient: dict[str, Any] = {"type": "webhook", "endpoint": str(endpoint)}
        if source.get("http_body"):
            recipient["http_body"] = source["http_body"]
        if source.get("cert_errors"):
            recipient["cert_errors"] = source["cert_errors"]
        if source.get("generate_token"):
            recipient["generate_token"] = bool(source["generate_token"])
        alert_payload["recipients"] = [recipient]
    events = _collect_event_list(source)
    if events:
        alert_payload["audit_events"] = events
    before_payload: dict[str, Any] = {}
    if change.kind in (ChangeKind.UPDATE, ChangeKind.DELETE):
        if change.before.get("name"):
            before_payload["name"] = str(change.before["name"])
        if change.kind is ChangeKind.UPDATE and change.before.get("endpoint"):
            before_payload["recipients"] = [
                {"type": "webhook", "endpoint": str(change.before["endpoint"])}
            ]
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
    raw = (
        _run_siem_command(
            "AuditAlertList",
            lambda: mod.AuditAlertList().execute(params, format="json", reload=True),
        )
        or "[]"
    )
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
    # Caller must separately validate the explicit manifest pin; a discovered
    # keeper_uid, name, or uid_ref cannot authorise this mutation.
    matches = [
        row for row in rows if change.keeper_uid and _alert_target(row) == str(change.keeper_uid)
    ]
    if len(matches) > 1:
        raise ValueError("planned audit-alert identity is ambiguous; re-plan before writing")
    return matches[0] if matches else None


def _alerts_named(rows: list[dict[str, Any]], name: str) -> list[dict[str, Any]]:
    if not name:
        return []
    return [row for row in rows if str(row.get("name") or "").casefold() == name.casefold()]


def _alert_target(row: dict[str, Any]) -> str:
    native_id = normalise_native_alert_id(row.get("id"))
    return str(native_id) if native_id is not None else ""


def _require_explicit_alert_pin(change: Change) -> None:
    pin = change.after.get("native_alert_id")
    if change.kind is ChangeKind.CREATE:
        valid = pin is None
    else:
        valid = type(pin) is int and pin > 0 and str(pin) == change.keeper_uid
    if not valid:
        raise CapabilityError.from_command(
            family="keeper-siem.v1",
            reason=(
                "existing SIEM writes require an explicit native_alert_id pin matching "
                "the planned numeric ID; CREATE must not carry an existing-ID pin"
            ),
            uid_ref=change.uid_ref,
            next_action=(
                "independently review the native numeric alert ID, set native_alert_id "
                "in the manifest and re-plan; IDs express target intent, not ownership"
            ),
        )


def _alert_create_kwargs(change: Change, desired_name: str) -> dict[str, Any]:
    payload = change.after
    raw_freq = payload.get("frequency", "1:event")
    kwargs: dict[str, Any] = {
        "name": desired_name,
        "frequency": _normalise_commander_frequency(raw_freq, change=change),
        "active": "on" if payload.get("active", True) else "off",
    }
    events = _collect_event_list(payload)
    if events:
        kwargs["audit_event"] = list(events)
    return kwargs


def _alert_update_kwargs(change: Change, target: str) -> dict[str, Any]:
    payload = change.after
    kwargs: dict[str, Any] = {"target": target}
    if "name" in payload:
        kwargs["name"] = payload["name"]
    if "frequency" in payload:
        kwargs["frequency"] = _normalise_commander_frequency(payload["frequency"], change=change)
    if (
        "audit_events" in payload
        or "include_events" in payload
        or (
            isinstance(payload.get("filter"), Mapping)
            and ("event_types" in payload["filter"] or "include_events" in payload["filter"])
        )
    ):
        kwargs["audit_event"] = _collect_event_list(payload)
    if "active" in payload:
        kwargs["active"] = "on" if payload["active"] else "off"
    return kwargs


def _recipient_payloads(change: Change) -> list[dict[str, Any]]:
    if "recipients" not in change.after:
        return []
    recipients = change.after.get("recipients") or []
    return [dict(row) for row in recipients if isinstance(row, dict)]


def _recipient_kwargs(
    recipient: dict[str, Any],
    *,
    target: str,
    change: Change | None = None,
) -> dict[str, Any]:
    r_type = recipient.get("type", "webhook")
    endpoint = str(recipient.get("endpoint") or "")
    kwargs: dict[str, Any] = {"target": target, "action": "add"}
    if r_type == "webhook":
        kwargs["webhook"] = endpoint
        if "http_body" in recipient:
            uid_label = (change.uid_ref or change.title) if change is not None else "siem_alert"
            _validate_siem_http_body(
                recipient.get("http_body"),
                change=change,
                uid_label=str(uid_label or "siem_alert"),
            )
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


def _recipient_identity_key(recipient: Mapping[str, Any]) -> tuple[str, str, str, str]:
    r_type = str(recipient.get("type") or "webhook").strip().lower()
    endpoint = str(recipient.get("endpoint") or "").strip()
    if r_type == "webhook":
        http_body = str(recipient.get("http_body") or "")
        cert_errors = str(recipient.get("cert_errors") or "enforce").strip().lower()
        return (r_type, endpoint, http_body, cert_errors)
    return (r_type, endpoint, "", "")


def _load_live_alert_recipient_rows(
    mod: Any,
    params: Any,
    keeper_uid: str,
    existing_alert: Mapping[str, Any],
) -> tuple[list[dict[str, Any]] | None, bool]:
    """Load raw native recipient rows for *keeper_uid* when AuditSettingMixin is available."""
    settings_mixin = getattr(mod, "AuditSettingMixin", None)
    if settings_mixin is not None and callable(getattr(settings_mixin, "load_settings", None)):
        settings = _run_siem_command(
            "AuditSettingMixin.load_settings",
            lambda: settings_mixin.load_settings(params, reload=True),
        )
        if isinstance(settings, Mapping) and isinstance(settings.get("AuditAlertFilter"), list):
            matches = [
                row
                for row in settings["AuditAlertFilter"]
                if isinstance(row, Mapping) and _alert_target(dict(row)) == keeper_uid
            ]
            if len(matches) != 1:
                raise ValueError(
                    "planned audit-alert recipient state is missing or ambiguous; re-plan before updating"
                )
            alert_cfg = matches[0]
            raw_recs = alert_cfg.get("recipients")
            if raw_recs is not None and (
                not isinstance(raw_recs, list)
                or any(not isinstance(item, Mapping) for item in raw_recs)
            ):
                raise ValueError("planned audit-alert recipients state is malformed")
            return [dict(item) for item in (raw_recs or [])], alert_cfg.get(
                "sendToOriginator"
            ) is True

    for holder in (settings_mixin, getattr(mod, "AuditAlertRecipients", None)):
        getter = getattr(holder, "get_alert_configuration", None) if holder is not None else None
        if not callable(getter):
            continue

        def _fetch_cfg(g: Any = getter) -> Any:
            return g(params, keeper_uid)

        cfg = _run_siem_command(
            "AuditSettingMixin.get_alert_configuration",
            _fetch_cfg,
        )
        if isinstance(cfg, Mapping):
            if _alert_target(dict(cfg)) and _alert_target(dict(cfg)) != keeper_uid:
                raise ValueError("audit-alert configuration readback returned mismatched ID")
            raw_recs = cfg.get("recipients")
            if raw_recs is not None and (
                not isinstance(raw_recs, list)
                or any(not isinstance(item, Mapping) for item in raw_recs)
            ):
                raise ValueError("planned audit-alert recipients state is malformed")
            return [dict(item) for item in (raw_recs or [])], cfg.get("sendToOriginator") is True

    if "recipients" in existing_alert:
        raw_recs = existing_alert.get("recipients")
        if raw_recs is not None and (
            not isinstance(raw_recs, list)
            or any(not isinstance(item, Mapping) for item in raw_recs)
        ):
            raise ValueError("planned audit-alert recipients state is malformed")
        return (
            [dict(item) for item in (raw_recs or [])],
            existing_alert.get("sendToOriginator") is True,
        )
    return None, False


def _plan_recipient_reconciliation(
    live_raw_recipients: list[dict[str, Any]],
    desired_recipients: list[dict[str, Any]],
) -> tuple[list[int], list[dict[str, Any]]]:
    """Match desired recipients against live recipients and return ``(delete_ids, to_add)``."""
    seen_ids: set[int] = set()
    parsed_live: list[tuple[int | None, dict[str, Any], tuple[str, str, str, str] | None]] = []
    for raw_row in live_raw_recipients:
        r_id = normalise_native_alert_id(raw_row.get("id"))
        if r_id is not None:
            if r_id in seen_ids:
                raise ValueError(
                    "existing audit-alert recipients contain duplicate native IDs; refusing unsafe removal"
                )
            seen_ids.add(r_id)
        normalised = _recipients_from_alert([raw_row])
        key = (
            _recipient_identity_key(normalised[0])
            if len(normalised) == 1 and raw_row.get("disabled") is not True
            else None
        )
        parsed_live.append((r_id, raw_row, key))

    consumed_live_indices: set[int] = set()
    to_add: list[dict[str, Any]] = []
    for desired in desired_recipients:
        if desired.get("generate_token"):
            to_add.append(desired)
            continue
        desired_key = _recipient_identity_key(desired)
        matched_idx = next(
            (
                idx
                for idx, (r_id, _raw, live_key) in enumerate(parsed_live)
                if idx not in consumed_live_indices and r_id is not None and live_key == desired_key
            ),
            None,
        )
        if matched_idx is not None:
            consumed_live_indices.add(matched_idx)
        else:
            to_add.append(desired)

    ids_to_remove: list[int] = []
    for idx, (r_id, _raw, _live_key) in enumerate(parsed_live):
        if idx in consumed_live_indices:
            continue
        if r_id is None:
            raise ValueError(
                "existing audit-alert recipient has no verifiable numeric ID; refusing unsafe removal"
            )
        ids_to_remove.append(r_id)

    return ids_to_remove, to_add


def _normalise_live_alert(row: dict[str, Any]) -> dict[str, Any]:
    out = dict(row)
    name = str(out.get("name") or "")
    out.setdefault("uid_ref", name)
    out.pop("native_alert_id", None)  # Observation is not an explicit manifest pin.
    out["keeper_uid"] = _alert_target(row)
    return out


def _discover_alert_rows(mod: Any, params: Any, manifest_source: Any) -> list[dict[str, Any]]:
    settings_mixin = getattr(mod, "AuditSettingMixin", None)
    if settings_mixin is None:
        alert_rows = _list_existing_alerts(mod, params)
        _reject_duplicate_alert_names(alert_rows)
        id_to_uid_ref = _manifest_alert_uid_refs(manifest_source)
        return [_normalise_live_alert_with_manifest_uid(row, id_to_uid_ref) for row in alert_rows]

    settings = (
        _run_siem_command(
            "AuditSettingMixin.load_settings",
            lambda: settings_mixin.load_settings(params, reload=True),
        )
        or {}
    )
    alert_rows = settings.get("AuditAlertFilter") or []
    if not isinstance(alert_rows, list):
        return []
    _reject_duplicate_alert_names(alert_rows)
    id_to_uid_ref = _manifest_alert_uid_refs(manifest_source)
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
            id_to_uid_ref=id_to_uid_ref,
        )
        for row in alert_rows
        if isinstance(row, dict)
    ]


def _reject_duplicate_alert_names(rows: list[Any]) -> None:
    """Refuse ambiguous native names before assigning manifest references."""
    seen: set[str] = set()
    for row in rows:
        if not isinstance(row, Mapping) or not row.get("name"):
            continue
        name = str(row["name"]).casefold()
        if name in seen:
            raise CapabilityError.from_command(
                family="keeper-siem.v1",
                reason="duplicate case-insensitive native alert names; discovery is ambiguous",
                next_action="resolve duplicate alert names before discovery or planning",
            )
        seen.add(name)


def _manifest_alert_uid_refs(manifest_source: Any) -> dict[str, str]:
    if hasattr(manifest_source, "model_dump"):
        data = manifest_source.model_dump(mode="python", exclude_none=True, by_alias=True)
    elif isinstance(manifest_source, Mapping):
        data = manifest_source
    else:
        data = {}
    result: dict[str, str] = {}
    rows = [*(data.get("alerts") or []), *(data.get("sinks") or [])]
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        pin = row.get("native_alert_id")
        uid_ref = row.get("uid_ref")
        if type(pin) is int and pin > 0 and uid_ref:
            result[str(pin)] = str(uid_ref)
    return result


def _normalise_live_alert_with_manifest_uid(
    row: dict[str, Any],
    id_to_uid_ref: dict[str, str],
) -> dict[str, Any]:
    out = _normalise_live_alert(row)
    target = _alert_target(row)
    if target in id_to_uid_ref:
        out["uid_ref"] = id_to_uid_ref[target]
    return out


def _normalise_live_alert_from_settings(
    row: dict[str, Any],
    *,
    context: dict[str, Any],
    event_lookup: dict[int, str],
    id_to_uid_ref: dict[str, str],
) -> dict[str, Any]:
    name = str(row.get("name") or "")
    alert_id = _alert_target(row)
    return {
        "uid_ref": id_to_uid_ref.get(alert_id, name),
        "keeper_uid": alert_id,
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
    "_AUDIT_ALERTS_MODULE",
    "_NEXT_ACTION",
    "SiemHandler",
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
