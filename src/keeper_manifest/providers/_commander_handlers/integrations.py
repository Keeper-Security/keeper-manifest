"""Handler for the keeper-integrations-* Commander resource families.

Holds the Commander-touching integrations logic previously carried by
``keeper_manifest.providers._commander_mixins.integrations._IntegrationsMixin``. All
provider state and cross-method dispatch is constructor-injected as
callables so class- or instance-level monkeypatches on
``CommanderCliProvider`` keep working exactly as before the extraction.
"""

from __future__ import annotations

import importlib
import logging
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.vault._diff_helpers import (
    _extract_live_marker,
    _owned_by_current_manifest,
)
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.outcome_helpers import (
    outcome,
)
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.redact import extract_structured_secrets, redact_command_output
from keeper_manifest.providers._commander_handlers._integrations_discover import (
    _IntegrationsDiscoverMixin,
)
from keeper_manifest.providers._commander_handlers._integrations_helpers import (
    _add_scim_options,
    _alert_name,
    _api_key_change,
    _api_key_payload,
    _applied,
    _audit_alert_kwargs,
    _automator_edit_kwargs,
    _basic_outcome,
    _boolish,
    _consistent_uid,
    _discover_command_rows,
    _event_types_from_readback,
    _expiry_days_to_expires,
    _find_desired_by_name,
    _find_desired_scim,
    _first_present,
    _index_rows,
    _json_value,
    _manifest_rows,
    _noop,
    _normalise_api_key_row,
    _normalise_command_row,
    _normalise_command_rows,
    _normalise_events_alert_row,
    _normalise_scim_row,
    _payload_for,
    _plan_changes,
    _quiet_sdk_output,
    _resolve_sso_metadata_path,
    _result_id,
    _role_action_from_readback,
    _roles_from_readback,
    _run_command,
    _scim_target,
    _sso_idp_type,
    _sso_protocol_to_type,
    _sso_row_is_cloud,
    _sso_setting_value,
    _sso_settings_from_payload,
    _sso_settings_map,
    _sso_target,
    _string_or_none,
    _would,
)

# ---------------------------------------------------------------------------
# Module-level constants (moved from the mixin module)
# ---------------------------------------------------------------------------

_AUDIT_ALERTS_MODULE = "keepercommander.commands.audit_alerts"
_SCIM_MODULE = "keepercommander.commands.scim"
_DOMAIN_MODULE = "keepercommander.commands.domain_management.domain_commands"
_DOMAIN_ALIAS_MODULE = "keepercommander.commands.domain_management.alias_commands"
_AUTOMATOR_MODULE = "keepercommander.commands.automator"
_API_KEYS_MODULE = "keepercommander.commands.enterprise_api_keys"
_SSO_CLOUD_SP_MODULE = "keepercommander.commands.sso_cloud.sp_commands"
_SSO_CLOUD_CONFIG_MODULE = "keepercommander.commands.sso_cloud.config_commands"
_SSO_CLOUD_METADATA_MODULE = "keepercommander.commands.sso_cloud.metadata_commands"
_SSO_CLOUD_MIXIN_MODULE = "keepercommander.commands.sso_cloud.mixin"
_EMAIL_CONFIG_MODULE = "keepercommander.commands.email_commands"
LOGGER = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Type aliases for injected callables
# ---------------------------------------------------------------------------

GetKeeperParams = Callable[[], Any]
SessionRefresh = Callable[[Callable[[], Any]], Any]
EnsureCommanderVersion = Callable[[], None]
EnsureEnterpriseLoaded = Callable[[], None]
ApplyEnterpriseApiKeyCreate = Callable[[Change, bool], ApplyOutcome]
ApplyEnterpriseApiKeyDelete = Callable[[Change, bool], ApplyOutcome]


class IntegrationsHandler(_IntegrationsDiscoverMixin):
    """Commander plan/apply + discover helpers for the integrations resource families.

    Cross-method dispatch routes through injected provider-bound callables so
    monkeypatched provider methods stay effective, mirroring the historical
    mixin's dynamic ``self`` dispatch.
    """

    def __init__(
        self,
        *,
        get_keeper_params: GetKeeperParams,
        with_keeper_session_refresh: SessionRefresh,
        ensure_keepercommander_version_for_apply: EnsureCommanderVersion,
        ensure_enterprise_loaded: EnsureEnterpriseLoaded,
        apply_enterprise_api_key_create: ApplyEnterpriseApiKeyCreate,
        apply_enterprise_api_key_delete: ApplyEnterpriseApiKeyDelete,
    ) -> None:
        self._get_keeper_params = get_keeper_params
        self._with_keeper_session_refresh = with_keeper_session_refresh
        self._ensure_keepercommander_version_for_apply = ensure_keepercommander_version_for_apply
        self._ensure_enterprise_loaded = ensure_enterprise_loaded
        self._apply_enterprise_api_key_create = apply_enterprise_api_key_create
        self._apply_enterprise_api_key_delete = apply_enterprise_api_key_delete

    # ------------------------------------------------------------------
    # Discover
    # ------------------------------------------------------------------

    def discover_events_configuration(self, manifest_source: Any) -> dict[str, Any]:
        # The mixin also calls SDK detail readers outside command.execute.
        try:
            with _quiet_sdk_output():
                return super().discover_events_configuration(manifest_source)
        except (Exception, SystemExit) as exc:
            raise CapabilityError(
                reason=f"Commander discovery command for events failed: {type(exc).__name__}"
            ) from None

    def discover_identity_configuration(self, manifest_source: Any) -> dict[str, Any]:
        try:
            with _quiet_sdk_output():
                return super().discover_identity_configuration(manifest_source)
        except (Exception, SystemExit) as exc:
            raise CapabilityError(
                reason=f"Commander discovery command for identity failed: {type(exc).__name__}"
            ) from None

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
            if change.resource_type == "identity_sso_provider":
                outcomes.append(self._apply_identity_sso_provider(change, dry_run=dry_run))
                continue
            if change.resource_type == "identity_outbound_email":
                outcomes.append(self._apply_identity_outbound_email(change, dry_run=dry_run))
                continue
            outcomes.append(
                _noop(change, dry_run=dry_run, reason="identity object is declaration-only")
            )
        return outcomes

    # ------------------------------------------------------------------
    # Private apply helpers
    # ------------------------------------------------------------------

    def _alert_snapshot(self, change: Change) -> list[Mapping[str, Any]]:
        """Read native IDs without Commander's numeric-name lookup ambiguity."""

        def read() -> Any:
            mod = importlib.import_module(_AUDIT_ALERTS_MODULE)
            return mod.AuditSettingMixin.load_settings(self._get_keeper_params(), reload=True)

        try:
            with _quiet_sdk_output():
                settings = self._with_keeper_session_refresh(read)
            rows = settings.get("AuditAlertFilter") if isinstance(settings, Mapping) else None
            if not isinstance(rows, list) or any(not isinstance(row, Mapping) for row in rows):
                raise ValueError("incomplete alert snapshot")
            ids = [self._native_alert_id(row) for row in rows]
            if len(set(ids)) != len(ids):
                raise ValueError("duplicate alert ID")
            return list(rows)
        except (Exception, SystemExit):
            raise CapabilityError.from_command(
                command="AuditSettingMixin.load_settings",
                reason="audit-alert apply requires Commander native alert ID readback",
                uid_ref=change.uid_ref or "",
                resource_type=change.resource_type,
                next_action="inspect existing alerts and re-plan; no recipient was attached",
            ) from None

    @staticmethod
    def _native_alert_id(row: Mapping[str, Any]) -> str:
        if row.get("id") in (None, ""):
            raise CapabilityError(reason="audit alert requires a physical native ID")
        target = _consistent_uid(row, "id", "alert_id", "keeper_uid")
        if target is None or not target.isdecimal() or int(target) <= 0:
            raise CapabilityError(reason="audit alert requires a physical native ID")
        return target

    def _prepare_alert_create(self, change: Change, name: str) -> set[str]:
        rows = self._alert_snapshot(change)
        if any(str(row.get("name") or "").casefold() == name.casefold() for row in rows):
            raise CapabilityError(
                reason="audit alert create name already exists", uid_ref=change.uid_ref
            )
        return {self._native_alert_id(row) for row in rows}

    def _created_alert_id(self, change: Change, name: str, prior_ids: set[str]) -> str:
        matches = [
            row
            for row in self._alert_snapshot(change)
            if str(row.get("name") or "").casefold() == name.casefold()
        ]
        if len(matches) == 1:
            target = self._native_alert_id(matches[0])
            if target not in prior_ids:
                return target
        raise CapabilityError.from_command(
            reason="created audit alert native ID is missing or ambiguous; recipients not attached",
            uid_ref=change.uid_ref or "",
            resource_type=change.resource_type,
            next_action="inspect the possibly created alert and re-plan before retrying",
        )

    def _validate_alert_update(
        self, change: Change, target: str, *, dry_run: bool, params: Any = None
    ) -> None:
        if change.kind not in (ChangeKind.UPDATE, ChangeKind.DELETE) or dry_run:
            return
        planned_id = (
            change.keeper_uid
            or _consistent_uid(change.before or {}, "keeper_uid", "id", "alert_id")
            or _consistent_uid(change.after or {}, "keeper_uid", "id", "alert_id")
        )
        if (
            planned_id != target
            or not target.isdecimal()
            or int(target) <= 0
            or not change.manifest_name
        ):
            raise CapabilityError(
                reason=f"audit alert {change.kind.value} requires a physical UID and manifest identity",
                uid_ref=change.uid_ref,
            )
        try:
            mod = importlib.import_module(_AUDIT_ALERTS_MODULE)

            def read() -> Any:
                current = self._get_keeper_params() if params is None else params
                if params is not None:
                    # Refresh and resolve on exactly the params passed to execute.
                    settings = mod.AuditSettingMixin.load_settings(current, reload=True)
                    rows = (
                        settings.get("AuditAlertFilter") if isinstance(settings, Mapping) else None
                    )
                    if not isinstance(rows, list):
                        raise ValueError("native alert snapshot unavailable")
                    ids = [self._native_alert_id(row) for row in rows]
                    if len(set(ids)) != len(ids) or ids.count(target) != 1:
                        raise ValueError("native alert identity missing or ambiguous")
                return mod.AuditSettingMixin.get_alert_configuration(current, target)

            with _quiet_sdk_output():
                alert = read() if params is not None else self._with_keeper_session_refresh(read)
        except (Exception, SystemExit):
            raise CapabilityError(
                reason=f"audit alert {change.kind.value} identity readback failed",
                uid_ref=change.uid_ref,
            ) from None
        if not isinstance(alert, Mapping) or self._native_alert_id(alert) != target:
            raise CapabilityError(reason="audit alert UID mismatch", uid_ref=change.uid_ref)
        marker = _extract_live_marker(alert) or {}
        if not marker:
            raise CapabilityError.from_command(
                reason=(
                    f"audit alert {change.kind.value} unsupported: "
                    "no persisted manifest ownership marker"
                ),
                uid_ref=change.uid_ref or "",
                resource_type=change.resource_type,
                next_action=(
                    "Commander alert CREATE does not persist manifest markers; "
                    "use a provider with a supported ownership-marker surface"
                ),
            )
        if (
            not _owned_by_current_manifest(
                marker,
                uid_ref=change.uid_ref,
                manifest_name=change.manifest_name,
                resource_type=change.resource_type,
            )
            or marker.get("uid_ref") != change.uid_ref
            or marker.get("resource_type") != change.resource_type
        ):
            raise CapabilityError(reason="audit alert ownership mismatch", uid_ref=change.uid_ref)
        known_secrets = extract_structured_secrets([change.before, change.after, alert])
        for payload in (change.before, change.after, alert):
            auth_header = (payload or {}).get("auth_header")
            if isinstance(auth_header, str):
                known_secrets.add(auth_header)
        safe_owner = redact_command_output(
            None,
            change.manifest_name,
            extra_secrets=known_secrets,
        )
        LOGGER.info(
            "integration target verified uid=%s type=%s owner_manifest=%r owner_verified=true",
            target,
            change.resource_type,
            safe_owner,
        )

    def _recipient_configuration(self, change: Change, target: str) -> Mapping[str, Any]:
        try:
            with _quiet_sdk_output():
                mod = importlib.import_module(_AUDIT_ALERTS_MODULE)
                result = self._with_keeper_session_refresh(
                    lambda: mod.AuditSettingMixin.get_alert_configuration(
                        self._get_keeper_params(), target
                    )
                )
            if not isinstance(result, Mapping) or self._native_alert_id(result) != target:
                raise ValueError("native alert UID mismatch")
            return result
        except (Exception, SystemExit):
            raise CapabilityError(
                reason="audit alert recipient readback failed", uid_ref=change.uid_ref
            ) from None

    def _new_alert_session_guard(self) -> Callable[[Any], None]:
        """Bind ephemeral CREATE provenance; it is not persisted ownership."""
        original = self._get_keeper_params()
        fields = ("session_token", "account_uid_bytes", "user")
        identity = tuple(getattr(original, field, None) for field in fields)

        def check(params: Any) -> None:
            if (
                params is not original
                or tuple(getattr(params, field, None) for field in fields) != identity
            ):
                raise CapabilityError(reason="new audit alert session changed; inspect and re-plan")

        return check

    def _new_alert_recipient_guard(
        self, change: Change, target: str, name: str, session_guard: Callable[[Any], None]
    ) -> Callable[[Any], None]:
        def check(params: Any) -> None:
            session_guard(params)
            mod = importlib.import_module(_AUDIT_ALERTS_MODULE)
            settings = mod.AuditSettingMixin.load_settings(params, reload=True)
            rows = settings.get("AuditAlertFilter") if isinstance(settings, Mapping) else None
            if not isinstance(rows, list):
                raise CapabilityError(reason="new audit alert native snapshot unavailable")
            matches = [row for row in rows if self._native_alert_id(row) == target]
            if len(matches) != 1 or str(matches[0].get("name") or "").casefold() != name.casefold():
                raise CapabilityError(
                    reason="new audit alert identity changed; inspect and re-plan"
                )
            marker = _extract_live_marker(matches[0])
            if marker and (
                not change.manifest_name
                or not _owned_by_current_manifest(
                    marker,
                    uid_ref=change.uid_ref,
                    manifest_name=change.manifest_name,
                    resource_type=change.resource_type,
                )
                or marker.get("uid_ref") != change.uid_ref
                or marker.get("resource_type") != change.resource_type
            ):
                raise CapabilityError(
                    reason="new audit alert ownership changed; inspect and re-plan"
                )

        return check

    def _email_recipient_updates(
        self, change: Change, payload: Mapping[str, Any], alert_name: str
    ) -> list[dict[str, Any]]:
        if change.kind is not ChangeKind.UPDATE or "notify_emails" not in payload:
            return []
        alert = self._recipient_configuration(change, alert_name)
        current = {
            str(row.get("email")): row
            for row in alert.get("recipients", [])
            if row.get("email") and row.get("name") == row.get("email")
        }
        desired = set(payload.get("notify_emails") or [])
        operations = [
            {"target": alert_name, "action": "delete", "recipient": str(row["id"])}
            for email, row in current.items()
            if email not in desired
        ]
        operations.extend(
            {"target": alert_name, "action": "add", "name": email, "email": email}
            for email in sorted(desired - current.keys())
        )
        return operations

    def _webhook_recipient_updates(
        self, change: Change, payload: Mapping[str, Any], target: str
    ) -> list[dict[str, Any]]:
        if change.kind is not ChangeKind.UPDATE or not {"webhook_url", "cert_errors"}.intersection(
            change.after or {}
        ):
            return []
        alert = self._recipient_configuration(change, target)
        matches = [
            row
            for row in alert.get("recipients", [])
            if row.get("name") == alert.get("name") and isinstance(row.get("webhook"), Mapping)
        ]
        if len(matches) > 1:
            raise CapabilityError(
                reason="alert webhook recipient identity is ambiguous", uid_ref=change.uid_ref
            )
        kwargs = {"target": target, "action": "edit" if matches else "add"}
        if matches:
            kwargs["recipient"] = str(matches[0]["id"])
        else:
            kwargs["name"] = str(alert.get("name") or change.title)
        for source, dest in (("webhook_url", "webhook"), ("cert_errors", "cert_errors")):
            if source in change.after:
                kwargs[dest] = change.after[source]
        return [kwargs]

    def _apply_event_route(self, change: Change, *, dry_run: bool) -> ApplyOutcome:
        payload = _payload_for(change)
        alert_name = _alert_name(change, payload)
        self._validate_alert_update(change, alert_name, dry_run=dry_run)
        if change.kind is ChangeKind.DELETE:
            kwargs = {"target": alert_name, "force": True}
            if dry_run:
                return _would(change, "audit_alert_delete", kwargs)
            self._run_command(
                module_name=_AUDIT_ALERTS_MODULE,
                command_name="AuditAlertDelete",
                kwargs=kwargs,
                change=change,
                failure_label="keeper-integrations-events.v1 audit-alert delete",
                next_action="upgrade keepercommander to a version that ships audit-alert commands",
            )
            return _applied(change, "delete", alert_name, kwargs)

        recipient_updates = (
            [] if dry_run else self._webhook_recipient_updates(change, payload, alert_name)
        )
        kwargs = _audit_alert_kwargs(change, payload)
        command_name = "AuditAlertAdd" if change.kind is ChangeKind.CREATE else "AuditAlertEdit"
        if command_name == "AuditAlertEdit":
            kwargs["target"] = alert_name
            if "name" not in (change.after or {}):
                kwargs.pop("name", None)
        if dry_run:
            return _would(
                change,
                "audit_alert_add" if change.kind is ChangeKind.CREATE else "audit_alert_edit",
                kwargs,
            )
        prior_ids = (
            self._prepare_alert_create(change, alert_name)
            if change.kind is ChangeKind.CREATE
            else set()
        )
        session_guard = (
            self._new_alert_session_guard() if change.kind is ChangeKind.CREATE else None
        )
        self._run_command(
            module_name=_AUDIT_ALERTS_MODULE,
            command_name=command_name,
            kwargs=kwargs,
            change=change,
            failure_label="keeper-integrations-events.v1 audit-alert apply",
            next_action="upgrade keepercommander to a version that ships audit-alert commands",
            before_execute=session_guard,
        )
        if change.kind is ChangeKind.CREATE:
            created_id = self._created_alert_id(change, alert_name, prior_ids)
            assert session_guard is not None
            recip_kwargs = {
                "target": created_id,
                "action": "add",
                "name": alert_name,
                "webhook": str(payload.get("webhook_url") or ""),
                "cert_errors": str(payload.get("cert_errors") or "enforce"),
            }
            self._run_command(
                module_name=_AUDIT_ALERTS_MODULE,
                command_name="AuditAlertRecipients",
                kwargs=recip_kwargs,
                change=change,
                failure_label="keeper-integrations-events.v1 recipient add",
                next_action="upgrade keepercommander to a version that ships audit-alert commands",
                before_execute=self._new_alert_recipient_guard(
                    change, created_id, alert_name, session_guard
                ),
            )
        for recip_kwargs in recipient_updates:
            self._run_command(
                module_name=_AUDIT_ALERTS_MODULE,
                command_name="AuditAlertRecipients",
                kwargs=recip_kwargs,
                change=change,
                failure_label="webhook recipient reconciliation",
                next_action="verify the alert recipient configuration",
            )
        return _applied(
            change,
            "create" if change.kind is ChangeKind.CREATE else "update",
            created_id if change.kind is ChangeKind.CREATE else alert_name,
            kwargs,
        )

    def _apply_events_audit_alert(self, change: Change, *, dry_run: bool) -> ApplyOutcome:
        payload = _payload_for(change)
        alert_name = _alert_name(change, payload)
        self._validate_alert_update(change, alert_name, dry_run=dry_run)
        if change.kind is ChangeKind.DELETE:
            kwargs = {"target": alert_name, "force": True}
            if dry_run:
                return _would(change, "audit_alert_delete", kwargs)
            self._run_command(
                module_name=_AUDIT_ALERTS_MODULE,
                command_name="AuditAlertDelete",
                kwargs=kwargs,
                change=change,
                failure_label="keeper-integrations-events.v1 audit-alert delete",
                next_action="upgrade keepercommander to a version that ships audit-alert commands",
            )
            return _applied(change, "delete", alert_name, kwargs)

        recipient_updates = (
            [] if dry_run else self._email_recipient_updates(change, payload, alert_name)
        )
        kwargs = (
            {
                "name": alert_name,
                "frequency": str(payload.get("frequency") or "1:event"),
                "audit_event": list(payload.get("event_types") or []),
                "active": "on" if payload.get("active", True) else "off",
            }
            if change.kind is ChangeKind.CREATE
            else {"target": alert_name}
        )
        if change.kind is ChangeKind.UPDATE:
            for source, dest in (
                ("name", "name"),
                ("event_types", "audit_event"),
                ("frequency", "frequency"),
            ):
                if source in (change.after or {}):
                    kwargs[dest] = change.after[source]
            if "active" in (change.after or {}):
                kwargs["active"] = "on" if change.after["active"] else "off"
        command_name = "AuditAlertAdd" if change.kind is ChangeKind.CREATE else "AuditAlertEdit"
        if command_name == "AuditAlertEdit":
            kwargs["target"] = alert_name
        if dry_run:
            return _would(
                change,
                "audit_alert_add" if change.kind is ChangeKind.CREATE else "audit_alert_edit",
                kwargs,
            )
        prior_ids = (
            self._prepare_alert_create(change, alert_name)
            if change.kind is ChangeKind.CREATE
            else set()
        )
        session_guard = (
            self._new_alert_session_guard() if change.kind is ChangeKind.CREATE else None
        )
        self._run_command(
            module_name=_AUDIT_ALERTS_MODULE,
            command_name=command_name,
            kwargs=kwargs,
            change=change,
            failure_label="keeper-integrations-events.v1 audit-alert apply",
            next_action="upgrade keepercommander to a version that ships audit-alert commands",
            before_execute=session_guard,
        )
        if change.kind is ChangeKind.CREATE:
            created_id = self._created_alert_id(change, alert_name, prior_ids)
            assert session_guard is not None
            for email in payload.get("notify_emails") or []:
                recip_kwargs = {
                    "target": created_id,
                    "action": "add",
                    "name": str(email),
                    "email": str(email),
                }
                self._run_command(
                    module_name=_AUDIT_ALERTS_MODULE,
                    command_name="AuditAlertRecipients",
                    kwargs=recip_kwargs,
                    change=change,
                    failure_label="keeper-integrations-events.v1 recipient add",
                    next_action="upgrade keepercommander to a version that ships audit-alert commands",
                    before_execute=self._new_alert_recipient_guard(
                        change, created_id, alert_name, session_guard
                    ),
                )
        for recip_kwargs in recipient_updates:
            self._run_command(
                module_name=_AUDIT_ALERTS_MODULE,
                command_name="AuditAlertRecipients",
                kwargs=recip_kwargs,
                change=change,
                failure_label="recipient reconciliation",
                next_action="verify the alert recipient configuration",
            )
        return _applied(
            change,
            "create" if change.kind is ChangeKind.CREATE else "update",
            created_id if change.kind is ChangeKind.CREATE else alert_name,
            kwargs,
        )

    def _apply_identity_domain(self, change: Change, *, dry_run: bool) -> ApplyOutcome:
        payload = _payload_for(change)
        domain = str(payload.get("name") or change.uid_ref or change.title)
        if change.kind is ChangeKind.DELETE:
            kwargs = {"action": "delete", "domain": domain, "format": "json", "force": True}
            if dry_run:
                return _would(change, "domain_reserve_delete", kwargs)
            self._run_command(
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
        desired_aliases = [str(a) for a in (payload.get("aliases") or []) if str(a)]
        before_aliases = [str(a) for a in ((change.before or {}).get("aliases") or []) if str(a)]
        if change.kind is ChangeKind.CREATE:
            before_aliases = []
        add_aliases = sorted(set(desired_aliases) - set(before_aliases))
        delete_aliases = sorted(set(before_aliases) - set(desired_aliases))
        if dry_run:
            dry_kwargs = dict(kwargs)
            if add_aliases:
                dry_kwargs["add_aliases"] = add_aliases
            if delete_aliases:
                dry_kwargs["delete_aliases"] = delete_aliases
            return _would(change, f"domain_reserve_{action}", dry_kwargs)
        self._run_command(
            module_name=_DOMAIN_MODULE,
            command_name="ReserveDomainCommand",
            kwargs=kwargs,
            change=change,
            failure_label="keeper-integrations-identity.v1 domain reserve",
            next_action="upgrade keepercommander to a version that ships domain management commands",
        )
        # Aliases require a verified/reserved domain (Commander create_domain_alias).
        if action == "add":
            if add_aliases:
                self._run_command(
                    module_name=_DOMAIN_ALIAS_MODULE,
                    command_name="CreateDomainAliasCommand",
                    kwargs={"domain": domain, "alias": add_aliases, "format": "json"},
                    change=change,
                    failure_label="keeper-integrations-identity.v1 domain alias create",
                    next_action=(
                        "upgrade keepercommander to a version that ships domain alias commands "
                        "and ensure the domain is reserved/verified"
                    ),
                )
            if delete_aliases:
                self._run_command(
                    module_name=_DOMAIN_ALIAS_MODULE,
                    command_name="DeleteDomainAliasCommand",
                    kwargs={
                        "domain": domain,
                        "alias": delete_aliases,
                        "format": "json",
                        "force": True,
                    },
                    change=change,
                    failure_label="keeper-integrations-identity.v1 domain alias delete",
                    next_action=(
                        "upgrade keepercommander to a version that ships domain alias commands"
                    ),
                )
        applied_kwargs = dict(kwargs)
        if add_aliases:
            applied_kwargs["add_aliases"] = add_aliases
        if delete_aliases:
            applied_kwargs["delete_aliases"] = delete_aliases
        return _applied(
            change,
            "create" if change.kind is ChangeKind.CREATE else "update",
            domain,
            applied_kwargs,
        )

    def _apply_identity_scim(self, change: Change, *, dry_run: bool) -> ApplyOutcome:
        payload = _payload_for(change)
        if change.kind is ChangeKind.DELETE:
            target = _scim_target(change)
            kwargs = {"target": target, "force": True}
            if dry_run:
                return _would(change, "scim_delete", kwargs)
            self._run_command(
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
                raise CapabilityError.from_command(
                    family="integrations-identity.v1",
                    command="ScimCreateCommand",
                    reason="keeper-integrations-identity.v1 SCIM create requires scim[].node_id",
                    uid_ref=change.uid_ref or "",
                    resource_type=change.resource_type,
                    next_action="set scim[].node_id to a Commander node id or resolvable node name",
                )
            kwargs = {"node": str(node)}
            _add_scim_options(kwargs, payload)
            if dry_run:
                return _would(change, "scim_create", kwargs)
            result = self._run_command(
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
        self._run_command(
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
            self._run_command(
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
            create_kwargs: dict[str, Any] = {"name": automator_name}
            if payload.get("node_id") is not None:
                create_kwargs["node"] = str(payload["node_id"])
            if dry_run:
                return _would(change, "automator_create", create_kwargs)
            self._run_command(
                module_name=_AUTOMATOR_MODULE,
                command_name="AutomatorCreateCommand",
                kwargs=create_kwargs,
                change=change,
                failure_label="keeper-integrations-identity.v1 automator create",
                next_action="upgrade keepercommander to a version that ships automator commands",
            )
            if payload.get("url") or payload.get("skills"):
                edit_kwargs = _automator_edit_kwargs(target=automator_name, payload=payload)
                self._run_command(
                    module_name=_AUTOMATOR_MODULE,
                    command_name="AutomatorEditCommand",
                    kwargs=edit_kwargs,
                    change=change,
                    failure_label="keeper-integrations-identity.v1 automator edit",
                    next_action="upgrade keepercommander to a version that ships automator commands",
                )
            return _applied(change, "create", automator_name, create_kwargs)

        kwargs = _automator_edit_kwargs(target=target, payload=payload)
        if dry_run:
            return _would(change, "automator_edit", kwargs)
        self._run_command(
            module_name=_AUTOMATOR_MODULE,
            command_name="AutomatorEditCommand",
            kwargs=kwargs,
            change=change,
            failure_label="keeper-integrations-identity.v1 automator edit",
            next_action="upgrade keepercommander to a version that ships automator commands",
        )
        return _applied(change, "update", target, kwargs)

    def _apply_identity_sso_provider(self, change: Change, *, dry_run: bool) -> ApplyOutcome:
        payload = _payload_for(change)
        name = str(payload.get("name") or change.uid_ref or change.title)
        target = _sso_target(change, payload)
        provider_type = str(payload.get("type") or "saml").strip().lower()
        if provider_type != "saml":
            raise CapabilityError.from_command(
                family="integrations-identity.v1",
                command="SsoCloudCreateCommand",
                reason=f"keeper-integrations-identity.v1 sso_providers only supports SAML today (got {provider_type})",
                uid_ref=change.uid_ref or "",
                resource_type=change.resource_type,
                next_action="use type: saml or keep oidc rows declaration-only until Commander adds OIDC support",
            )
        if payload.get("default_role_uid_ref"):
            raise CapabilityError.from_command(
                family="integrations-identity.v1",
                command="SsoCloudCreateCommand",
                reason="keeper-integrations-identity.v1 sso_providers default_role_uid_ref is not supported",
                uid_ref=change.uid_ref or "",
                resource_type=change.resource_type,
                next_action="remove default_role_uid_ref (Commander SSO Cloud has no default-role setting)",
            )
        if change.kind is ChangeKind.DELETE:
            kwargs = {"target": target, "force": True}
            if dry_run:
                return _would(change, "sso_cloud_delete", kwargs)
            self._run_command(
                module_name=_SSO_CLOUD_SP_MODULE,
                command_name="SsoCloudDeleteCommand",
                kwargs=kwargs,
                change=change,
                failure_label="keeper-integrations-identity.v1 sso-cloud delete",
                next_action="upgrade keepercommander to a version that ships sso-cloud commands",
            )
            return _applied(change, "delete", target, kwargs)

        settings = _sso_settings_from_payload(payload)
        metadata_url = _string_or_none(payload.get("metadata_url"))

        if change.kind is ChangeKind.CREATE:
            node = self._sso_create_node(payload)
            create_kwargs = {
                "name": name,
                "node": node,
                "idp_type": _sso_idp_type(payload),
                "format": "json",
            }
            if dry_run:
                return outcome(
                    change,
                    "would_apply",
                    {
                        "dry_run": True,
                        "would": "sso_cloud_create",
                        "kwargs": create_kwargs,
                        "settings": list(settings),
                        "metadata_url": metadata_url,
                    },
                    keeper_uid="",
                )
            self._run_command(
                module_name=_SSO_CLOUD_SP_MODULE,
                command_name="SsoCloudCreateCommand",
                kwargs=create_kwargs,
                change=change,
                failure_label="keeper-integrations-identity.v1 sso-cloud create",
                next_action="upgrade keepercommander to a version that ships sso-cloud commands",
            )
            keeper_uid = self._sso_refresh_and_resolve(name)
            target = keeper_uid or name
            if settings:
                self._run_command(
                    module_name=_SSO_CLOUD_CONFIG_MODULE,
                    command_name="SsoCloudSetCommand",
                    kwargs={"target": target, "setting": list(settings)},
                    change=change,
                    failure_label="keeper-integrations-identity.v1 sso-cloud set",
                    next_action="upgrade keepercommander to a version that ships sso-cloud commands",
                )
            if metadata_url:
                self._upload_sso_metadata(change, target=target, metadata_url=metadata_url)
            return _applied(change, "create", target, create_kwargs)

        if dry_run:
            return outcome(
                change,
                "would_apply",
                {
                    "dry_run": True,
                    "would": "sso_cloud_update",
                    "target": target,
                    "settings": list(settings),
                    "metadata_url": metadata_url,
                },
            )

        if settings:
            self._run_command(
                module_name=_SSO_CLOUD_CONFIG_MODULE,
                command_name="SsoCloudSetCommand",
                kwargs={"target": target, "setting": list(settings)},
                change=change,
                failure_label="keeper-integrations-identity.v1 sso-cloud set",
                next_action="upgrade keepercommander to a version that ships sso-cloud commands",
            )
        if metadata_url:
            self._upload_sso_metadata(change, target=target, metadata_url=metadata_url)
        return _applied(change, "update", target, {"target": target, "settings": list(settings)})

    def _apply_identity_outbound_email(self, change: Change, *, dry_run: bool) -> ApplyOutcome:
        payload = _payload_for(change)
        target_name = str(
            payload.get("name")
            or payload.get("from_address")
            or change.uid_ref
            or change.title
            or "outbound_email"
        )
        kwargs: dict[str, Any] = {
            "name": target_name,
            "provider": str(payload.get("provider") or "smtp"),
            "sender_email": str(payload.get("from_address") or ""),
        }
        if payload.get("reply_to"):
            kwargs["sender_name"] = str(payload["reply_to"])
        if payload.get("smtp_host"):
            kwargs["smtp_host"] = str(payload["smtp_host"])
        if payload.get("smtp_port"):
            kwargs["smtp_port"] = int(payload["smtp_port"])
        if change.kind is ChangeKind.DELETE:
            del_kwargs = {"config": target_name, "force": True}
            if dry_run:
                return _would(change, "email_config_delete", del_kwargs)
            self._run_command(
                module_name=_EMAIL_CONFIG_MODULE,
                command_name="EmailConfigDeleteCommand",
                kwargs=del_kwargs,
                change=change,
                failure_label="keeper-integrations-identity.v1 email-config delete",
                next_action="upgrade keepercommander to 18.0.0+ with email-config commands",
            )
            return _applied(change, "delete", target_name, del_kwargs)
        cmd_name = (
            "EmailConfigCreateCommand"
            if change.kind is ChangeKind.CREATE
            else "EmailConfigUpdateCommand"
        )
        would_name = (
            "email_config_create" if change.kind is ChangeKind.CREATE else "email_config_update"
        )
        if cmd_name == "EmailConfigUpdateCommand":
            kwargs["config"] = target_name
        if dry_run:
            return _would(change, would_name, kwargs)
        self._run_command(
            module_name=_EMAIL_CONFIG_MODULE,
            command_name=cmd_name,
            kwargs=kwargs,
            change=change,
            failure_label=f"keeper-integrations-identity.v1 email-config {change.kind.value}",
            next_action="upgrade keepercommander to 18.0.0+ with email-config commands",
        )
        return _applied(change, change.kind.value, target_name, kwargs)

    def _apply_integration_api_key(self, change: Change, *, dry_run: bool) -> ApplyOutcome:
        api_change = _api_key_change(change)
        if change.kind is ChangeKind.CREATE:
            return self._apply_enterprise_api_key_create(api_change, dry_run)
        if change.kind is ChangeKind.DELETE:
            return self._apply_enterprise_api_key_delete(api_change, dry_run)
        raise CapabilityError.from_command(
            family="integrations-events.v1",
            reason="integration API keys are immutable; revoke and create a replacement",
            uid_ref=change.uid_ref or "",
            resource_type=change.resource_type,
            next_action="remove the existing key with allow_delete=True, then apply the replacement",
        )

    # ------------------------------------------------------------------
    # SSO helpers (need provider context)
    # ------------------------------------------------------------------

    def _sso_create_node(self, payload: Mapping[str, Any]) -> str:
        node = payload.get("node_id") or payload.get("node")
        if node not in (None, ""):
            return str(node)

        self._ensure_enterprise_loaded()
        params = self._get_keeper_params()
        nodes = getattr(params, "enterprise", {}).get("nodes", [])
        for entry in nodes:
            try:
                if int(entry.get("parent_id", 0)) <= 0:
                    return str(entry.get("node_id"))
            except (TypeError, ValueError):
                continue
        raise CapabilityError.from_command(
            family="integrations-identity.v1",
            command="SsoCloudCreateCommand",
            reason="keeper-integrations-identity.v1 sso_providers could not resolve an enterprise root node",
            next_action="set sso_providers[].node_id or ensure enterprise data is available",
        )

    def _sso_refresh_and_resolve(self, name: str) -> str:
        self._ensure_enterprise_loaded()
        try:
            module = importlib.import_module(_SSO_CLOUD_MIXIN_MODULE)
            mixin = module.SsoCloudMixin()
        except (ImportError, AttributeError):
            raise CapabilityError.from_command(
                family="integrations-identity.v1",
                command="SsoCloudMixin",
                reason="keeper-integrations-identity.v1 sso-cloud lookup requires keepercommander sso-cloud",
                next_action="upgrade keepercommander to a version that ships sso-cloud commands",
            ) from None

        def _run() -> Any:
            return mixin.find_sso_service(self._get_keeper_params(), name)

        try:
            with _quiet_sdk_output():
                svc = self._with_keeper_session_refresh(_run)
        except (Exception, SystemExit) as exc:
            raise CapabilityError.from_command(
                command="SsoCloudMixin.find_sso_service",
                reason=f"sso-cloud identity readback failed: {type(exc).__name__}",
                next_action="inspect SSO configuration and re-plan",
            ) from None
        sp_id = svc.get("sso_service_provider_id") if isinstance(svc, Mapping) else None
        return "" if sp_id in (None, "") else str(sp_id)

    def _upload_sso_metadata(
        self,
        change: Change,
        *,
        target: str,
        metadata_url: str,
    ) -> None:
        path, cleanup = _resolve_sso_metadata_path(change, metadata_url)
        try:
            self._run_command(
                module_name=_SSO_CLOUD_METADATA_MODULE,
                command_name="SsoCloudUploadMetadataCommand",
                kwargs={"target": target, "file": str(path)},
                change=change,
                failure_label="keeper-integrations-identity.v1 sso-cloud upload",
                next_action="verify the metadata URL or file path is reachable",
            )
        finally:
            if cleanup:
                path.unlink(missing_ok=True)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _discover_command_rows(
        self,
        *,
        module_name: str,
        command_name: str,
        kwargs: dict[str, Any],
        headers: Sequence[str],
    ) -> list[dict[str, Any]]:
        """Instance method - delegates to module-level function using self as provider."""
        return _discover_command_rows(
            self,
            module_name=module_name,
            command_name=command_name,
            kwargs=kwargs,
            headers=headers,
        )

    def _run_command(
        self,
        *,
        module_name: str,
        command_name: str,
        kwargs: dict[str, Any],
        change: Change,
        failure_label: str,
        next_action: str,
        before_execute: Callable[[Any], None] | None = None,
    ) -> Any:
        """Instance method - delegates to module-level function using self as provider."""

        def preflight(params: Any) -> None:
            if module_name == _SCIM_MODULE and command_name in {
                "ScimEditCommand",
                "ScimDeleteCommand",
            }:
                self._validate_scim_target(params, str(kwargs["target"]))
            if module_name == _AUDIT_ALERTS_MODULE:
                if change.kind in (ChangeKind.UPDATE, ChangeKind.DELETE):
                    self._validate_alert_update(
                        change, str(kwargs["target"]), dry_run=False, params=params
                    )
                elif command_name == "AuditAlertAdd":
                    mod = importlib.import_module(_AUDIT_ALERTS_MODULE)
                    settings = mod.AuditSettingMixin.load_settings(params, reload=True)
                    rows = (
                        settings.get("AuditAlertFilter") if isinstance(settings, Mapping) else None
                    )
                    if not isinstance(rows, list) or any(
                        str(row.get("name") or "").casefold() == str(kwargs["name"]).casefold()
                        for row in rows
                    ):
                        raise CapabilityError(reason="audit alert create identity is not unique")
            if before_execute is not None:
                before_execute(params)

        return _run_command(
            self,
            module_name=module_name,
            command_name=command_name,
            kwargs=kwargs,
            change=change,
            failure_label=failure_label,
            next_action=next_action,
            before_execute=preflight,
        )

    @staticmethod
    def _validate_scim_target(params: Any, target: str) -> None:
        """Reject Commander's numeric node-ID alias before each native mutation."""
        mod = importlib.import_module(_SCIM_MODULE)
        refresh = getattr(mod.api, "qe", None)
        if not callable(refresh):
            raise CapabilityError(
                reason="SCIM mutation requires an error-propagating native enterprise refresh API"
            )
        # api.query_enterprise suppresses errors and can leave stale/partial data.
        # The underlying pinned loader propagates errors; clearing enterprise
        # makes it restart pagination rather than reuse an incremental snapshot.
        params.enterprise = None
        refresh(params, tree_key=None)
        enterprise = getattr(params, "enterprise", None)
        rows = enterprise.get("scims") if isinstance(enterprise, Mapping) else None
        if not target.isdecimal() or int(target) <= 0 or not isinstance(rows, list):
            raise CapabilityError(reason="SCIM mutation requires native scim_id readback")
        matches = [
            row
            for row in rows
            if isinstance(row, Mapping)
            and type(row.get("scim_id")) is int
            and row["scim_id"] == int(target)
        ]
        if len(matches) != 1 or mod.find_scim(params, target) is not matches[0]:
            raise CapabilityError(
                reason="SCIM native scim_id is missing or resolves to a node alias"
            )


__all__ = [
    "_API_KEYS_MODULE",
    "_AUDIT_ALERTS_MODULE",
    "_AUTOMATOR_MODULE",
    "_DOMAIN_ALIAS_MODULE",
    "_DOMAIN_MODULE",
    "_SCIM_MODULE",
    "_SSO_CLOUD_CONFIG_MODULE",
    "_SSO_CLOUD_METADATA_MODULE",
    "_SSO_CLOUD_MIXIN_MODULE",
    "_SSO_CLOUD_SP_MODULE",
    "IntegrationsHandler",
    "_add_scim_options",
    "_alert_name",
    "_api_key_change",
    "_api_key_payload",
    "_applied",
    "_audit_alert_kwargs",
    "_automator_edit_kwargs",
    "_basic_outcome",
    "_boolish",
    "_discover_command_rows",
    "_event_types_from_readback",
    "_expiry_days_to_expires",
    "_find_desired_by_name",
    "_find_desired_scim",
    "_first_present",
    "_index_rows",
    "_json_value",
    "_manifest_rows",
    "_manifest_rows",
    "_noop",
    "_normalise_api_key_row",
    "_normalise_command_row",
    "_normalise_command_rows",
    "_normalise_events_alert_row",
    "_normalise_scim_row",
    "_payload_for",
    "_plan_changes",
    "_resolve_sso_metadata_path",
    "_result_id",
    "_role_action_from_readback",
    "_roles_from_readback",
    "_run_command",
    "_scim_target",
    "_sso_idp_type",
    "_sso_protocol_to_type",
    "_sso_row_is_cloud",
    "_sso_setting_value",
    "_sso_settings_from_payload",
    "_sso_settings_map",
    "_sso_target",
    "_string_or_none",
    "_would",
]
