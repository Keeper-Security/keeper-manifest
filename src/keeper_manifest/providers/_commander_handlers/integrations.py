"""Handler for the keeper-integrations-* Commander resource families.

Holds the Commander-touching integrations logic previously carried by
``keeper_manifest.providers._commander_mixins.integrations._IntegrationsMixin``. All
provider state and cross-method dispatch is constructor-injected as
callables so class- or instance-level monkeypatches on
``CommanderCliProvider`` keep working exactly as before the extraction.
"""

from __future__ import annotations

import importlib
import json
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.error import URLError
from urllib.parse import urlparse
from urllib.request import Request

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.outcome_helpers import (
    noop_outcome,
    outcome,
    reason_conflict_outcome,
)
from keeper_manifest.core.path_guard import confined_path
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.url_guard import require_safe_url
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_keepercommander_version_for_apply,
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


class IntegrationsHandler:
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
        """Return live integrations-events state: audit-alert routes + API keys."""
        alert_rows = self._discover_command_rows(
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
        api_key_rows = self._discover_command_rows(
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
        mod = importlib.import_module(_AUDIT_ALERTS_MODULE)
        settings = getattr(mod, "AuditSettingMixin", None)
        if settings is not None:
            enriched = []
            for row in alert_rows:
                target = str(row.get("id") or row.get("alertUid") or row.get("name") or "")

                def read_detail(selected_target: str = target) -> Any:
                    return settings.get_alert_configuration(
                        self._get_keeper_params(), selected_target
                    )

                detail = self._with_keeper_session_refresh(read_detail)
                enriched.append({**row, "recipients": detail.get("recipients", [])})
            alert_rows = enriched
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
        scim_rows = self._discover_command_rows(
            module_name=_SCIM_MODULE,
            command_name="ScimListCommand",
            kwargs={"format": "json"},
            headers=("scim_id", "node_name", "node_id", "prefix", "status", "last_synced"),
        )
        api_key_rows = self._discover_command_rows(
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
        self._ensure_enterprise_loaded()
        sso_rows = self._discover_command_rows(
            module_name=_SSO_CLOUD_SP_MODULE,
            command_name="SsoCloudListCommand",
            kwargs={"format": "json"},
            headers=("sp_id", "name", "node_id", "node_name", "active", "is_cloud"),
        )
        domain_rows: list[dict[str, Any]] = []
        try:
            raw_domains = self._discover_command_rows(
                module_name=_DOMAIN_MODULE,
                command_name="ListDomainsCommand",
                kwargs={"format": "json"},
                headers=("domain_name", "Domain Name", "domain", "name"),
            )
            alias_rows = self._discover_command_rows(
                module_name=_DOMAIN_ALIAS_MODULE,
                command_name="GetDomainAliasCommand",
                kwargs={"format": "json"},
                headers=("domain", "alias", "Domain", "Alias"),
            )
            aliases_by_domain: dict[str, list[str]] = {}
            for row in alias_rows:
                domain_name = str(
                    row.get("domain") or row.get("Domain") or row.get("domain_name") or ""
                ).strip()
                alias_name = str(row.get("alias") or row.get("Alias") or "").strip()
                if domain_name and alias_name:
                    aliases_by_domain.setdefault(domain_name.casefold(), []).append(alias_name)
            for row in raw_domains:
                name = str(
                    row.get("domain_name")
                    or row.get("Domain Name")
                    or row.get("domain")
                    or row.get("name")
                    or ""
                ).strip()
                if not name:
                    continue
                domain_rows.append(
                    {
                        "name": name,
                        "verified": True,
                        "aliases": sorted(set(aliases_by_domain.get(name.casefold(), []))),
                    }
                )
            # Alias-only domains (reserved under another listing shape).
            known = {str(r.get("name", "")).casefold() for r in domain_rows}
            for domain_key, aliases in aliases_by_domain.items():
                if domain_key in known:
                    continue
                # Reconstruct display name from first alias row.
                display = next(
                    (
                        str(r.get("domain") or r.get("Domain") or "")
                        for r in alias_rows
                        if str(r.get("domain") or r.get("Domain") or "").casefold() == domain_key
                    ),
                    domain_key,
                )
                if display:
                    domain_rows.append(
                        {
                            "name": display,
                            "verified": True,
                            "aliases": sorted(set(aliases)),
                        }
                    )
        except CapabilityError:
            domain_rows = []
        desired = _manifest_rows(manifest_source)
        return {
            "domains": domain_rows,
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
            "sso_providers": _index_rows(
                (
                    self._normalise_sso_provider_row(
                        row, desired=desired.get("sso_providers") or []
                    )
                    for row in sso_rows
                    if _sso_row_is_cloud(row)
                ),
                key_fields=("keeper_uid", "uid_ref", "name"),
            ),
        }

    # ------------------------------------------------------------------
    # Apply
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

    def _normalise_sso_provider_row(
        self,
        row: Mapping[str, Any],
        *,
        desired: list[dict[str, Any]],
    ) -> dict[str, Any]:
        name = str(row.get("name") or "")
        desired_row = _find_desired_by_name(desired, name)
        out = dict(desired_row or {})
        out["name"] = name or str(out.get("name") or out.get("uid_ref") or "")
        sp_id = _first_present(row, "sp_id", "sso_service_provider_id", "keeper_uid")
        if sp_id not in (None, ""):
            out["keeper_uid"] = str(sp_id)
        out.setdefault("uid_ref", str(out.get("uid_ref") or name or sp_id or ""))

        config = self._sso_get_configuration(sp_id, name)
        if config is not None:
            settings = _sso_settings_map(config)
            protocol = getattr(config, "protocol", None)
            out["type"] = _sso_protocol_to_type(protocol)
            entity_id = _string_or_none(_sso_setting_value(settings, "sso_idp_entity_id"))
            if entity_id is not None:
                out["entity_id"] = entity_id
            metadata_name = _string_or_none(
                _sso_setting_value(settings, "sso_idp_metadata_filename")
            )
            if metadata_name is not None:
                out["metadata_url"] = metadata_name
        return out

    def _sso_get_configuration(self, sp_id: Any, name: str) -> Any | None:
        if sp_id in (None, ""):
            return None
        try:
            module = importlib.import_module(_SSO_CLOUD_MIXIN_MODULE)
            mixin = module.SsoCloudMixin()
        except (ImportError, AttributeError) as exc:
            raise CapabilityError.from_command(
                family="integrations-identity.v1",
                command="SsoCloudMixin",
                reason="keeper-integrations-identity.v1 sso-cloud readback requires keepercommander sso-cloud",
                next_action="upgrade keepercommander to a version that ships sso-cloud commands",
            ) from exc

        def _run() -> Any:
            return mixin.get_selected_configuration(self._get_keeper_params(), int(sp_id))

        try:
            return self._with_keeper_session_refresh(_run)
        except Exception as exc:
            raise CapabilityError.from_command(
                family="integrations-identity.v1",
                command="SsoCloudMixin.get_selected_configuration",
                reason=(
                    "keeper-integrations-identity.v1 sso-cloud readback failed: "
                    f"{type(exc).__name__}: {exc}"
                ),
                next_action=f"verify sso-cloud access for {name or sp_id}",
            ) from exc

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
    if change.kind is not ChangeKind.CREATE:
        return str(
            change.keeper_uid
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
    for value in (
        change.keeper_uid,
        (change.before or {}).get("keeper_uid"),
        (change.before or {}).get("scim_id"),
        (change.after or {}).get("scim_id"),
        change.uid_ref,
    ):
        if value not in (None, ""):
            return str(value)
    raise CapabilityError.from_command(
        family="integrations-identity.v1",
        command="ScimDeleteCommand",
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


def _sso_target(change: Change, payload: Mapping[str, Any]) -> str:
    for value in (
        change.keeper_uid,
        payload.get("keeper_uid"),
        payload.get("uid_ref"),
        payload.get("name"),
        change.uid_ref,
        change.title,
    ):
        if value not in (None, ""):
            return str(value)
    return ""


def _sso_settings_from_payload(payload: Mapping[str, Any]) -> list[str]:
    settings: list[str] = []
    entity_id = _string_or_none(payload.get("entity_id"))
    if entity_id is not None:
        settings.append(f"sso_idp_entity_id={entity_id}")
    return settings


def _sso_idp_type(payload: Mapping[str, Any]) -> str:
    raw = str(payload.get("idp_type") or "generic").strip().lower()
    return raw or "generic"


def _resolve_sso_metadata_path(change: Change, metadata_url: str) -> tuple[Path, bool]:
    parsed = urlparse(metadata_url)
    if parsed.scheme in {"http", "https"}:
        try:
            # `metadata_url` is manifest content, so it is only semi-trusted and
            # may arrive via a pull request. Require TLS and refuse internal
            # targets: the response body is uploaded into the tenant as SSO
            # metadata, which makes a loopback/RFC1918 fetch a semi-blind SSRF
            # with an exfiltration sink from inside the CI network boundary.
            safe_url = require_safe_url(
                metadata_url,
                context="keeper-integrations-identity.v1 sso-cloud metadata_url",
                allowed_schemes=frozenset({"https"}),
                allow_private_targets=False,
            )
            request = Request(safe_url, headers={"User-Agent": "keeper-manifest"})
            from keeper_manifest.core.url_guard import safe_urlopen

            with safe_urlopen(request, timeout=20) as response:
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
        except (URLError, OSError, ValueError) as exc:
            raise CapabilityError.from_command(
                family="integrations-identity.v1",
                command="SsoCloudUploadMetadataCommand",
                reason=(
                    "keeper-integrations-identity.v1 sso-cloud metadata download failed: "
                    f"{type(exc).__name__}: {exc}"
                ),
                uid_ref=change.uid_ref or "",
                resource_type=change.resource_type,
                next_action="use a reachable https:// metadata_url or a local file path",
            ) from exc
        handle = tempfile.NamedTemporaryFile(delete=False, suffix=".xml")
        handle.write(data)
        handle.flush()
        handle.close()
        return Path(handle.name), True

    try:
        path = confined_path(metadata_url, Path.cwd(), label="SSO metadata path")
    except ValueError as exc:
        raise CapabilityError.from_command(
            family="integrations-identity.v1",
            command="SsoCloudUploadMetadataCommand",
            reason=str(exc),
            uid_ref=change.uid_ref or "",
            resource_type=change.resource_type,
            next_action="use a relative metadata path inside the manifest workspace or an https:// URL",
        ) from exc
    if not path.is_file():
        raise CapabilityError.from_command(
            family="integrations-identity.v1",
            command="SsoCloudUploadMetadataCommand",
            reason=f"keeper-integrations-identity.v1 sso-cloud metadata file not found: {metadata_url}",
            uid_ref=change.uid_ref or "",
            resource_type=change.resource_type,
            next_action="set metadata_url to an existing file path or https:// URL",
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
    desired_row = _find_desired_by_name(desired.get("event_routes") or [], name)
    if desired_row is None:
        desired_row = _find_desired_by_name(desired.get("audit_alerts") or [], name)
    out: dict[str, Any] = {
        "uid_ref": str((desired_row or {}).get("uid_ref") or name or row.get("id") or "")
    }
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
    """Module-level wrapper - kept for test imports (original public surface)."""
    try:
        module = importlib.import_module(module_name)
        command_cls = getattr(module, command_name)
    except (ImportError, AttributeError) as exc:
        raise CapabilityError.from_command(
            command=command_name,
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
        raise CapabilityError.from_command(
            command=command_name,
            reason=f"{failure_label} failed: {type(exc).__name__}: {exc}",
            uid_ref=change.uid_ref or "",
            resource_type=change.resource_type,
            next_action="verify Commander enterprise admin permissions, then retry",
        ) from exc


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
    except (ImportError, AttributeError) as exc:
        raise CapabilityError.from_command(
            command=command_name,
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
        raise CapabilityError.from_command(
            command=command_name,
            reason=f"Commander discovery command {module_name}.{command_name} failed: {type(exc).__name__}: {exc}",
            next_action="verify Commander login, permissions, and command support",
        ) from exc
    return _normalise_command_rows(result, headers=headers)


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
