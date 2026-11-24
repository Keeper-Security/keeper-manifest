"""Handler for the keeper-integrations-* Commander resource families.

Holds the Commander-touching integrations logic previously carried by
``keeper_manifest.providers._commander_mixins.integrations._IntegrationsMixin``. All
provider state and cross-method dispatch is constructor-injected as
callables so class- or instance-level monkeypatches on
``CommanderCliProvider`` keep working exactly as before the extraction.
"""

from __future__ import annotations

import importlib
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.outcome_helpers import (
    outcome,
)
from keeper_manifest.core.planner import Plan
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

    def _email_recipient_updates(
        self, change: Change, payload: Mapping[str, Any], alert_name: str
    ) -> list[dict[str, Any]]:
        if change.kind is not ChangeKind.UPDATE or "notify_emails" not in payload:
            return []
        mod = importlib.import_module(_AUDIT_ALERTS_MODULE)
        alert = mod.AuditSettingMixin.get_alert_configuration(self._get_keeper_params(), alert_name)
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
        mod = importlib.import_module(_AUDIT_ALERTS_MODULE)
        alert = mod.AuditSettingMixin.get_alert_configuration(self._get_keeper_params(), target)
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
        self._run_command(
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
            self._run_command(
                module_name=_AUDIT_ALERTS_MODULE,
                command_name="AuditAlertRecipients",
                kwargs=recip_kwargs,
                change=change,
                failure_label="keeper-integrations-events.v1 recipient add",
                next_action="upgrade keepercommander to a version that ships audit-alert commands",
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
            change, "create" if change.kind is ChangeKind.CREATE else "update", alert_name, kwargs
        )

    def _apply_events_audit_alert(self, change: Change, *, dry_run: bool) -> ApplyOutcome:
        payload = _payload_for(change)
        alert_name = _alert_name(change, payload)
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
            kwargs.pop("name", None)
        if dry_run:
            return _would(
                change,
                "audit_alert_add" if change.kind is ChangeKind.CREATE else "audit_alert_edit",
                kwargs,
            )
        self._run_command(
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
                self._run_command(
                    module_name=_AUDIT_ALERTS_MODULE,
                    command_name="AuditAlertRecipients",
                    kwargs=recip_kwargs,
                    change=change,
                    failure_label="keeper-integrations-events.v1 recipient add",
                    next_action="upgrade keepercommander to a version that ships audit-alert commands",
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
            change, "create" if change.kind is ChangeKind.CREATE else "update", alert_name, kwargs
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
        except (ImportError, AttributeError) as exc:
            raise CapabilityError.from_command(
                family="integrations-identity.v1",
                command="SsoCloudMixin",
                reason="keeper-integrations-identity.v1 sso-cloud lookup requires keepercommander sso-cloud",
                next_action="upgrade keepercommander to a version that ships sso-cloud commands",
            ) from exc

        def _run() -> Any:
            return mixin.find_sso_service(self._get_keeper_params(), name)

        svc = self._with_keeper_session_refresh(_run)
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
    ) -> Any:
        """Instance method - delegates to module-level function using self as provider."""
        return _run_command(
            self,
            module_name=module_name,
            command_name=command_name,
            kwargs=kwargs,
            change=change,
            failure_label=failure_label,
            next_action=next_action,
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
