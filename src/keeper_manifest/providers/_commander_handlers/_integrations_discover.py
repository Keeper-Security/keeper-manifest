"""Discovery mixin for the integrations Commander resource families."""

from __future__ import annotations

import importlib
from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers._commander_handlers._integrations_helpers import (
    _find_desired_by_name,
    _first_present,
    _index_rows,
    _manifest_rows,
    _normalise_api_key_row,
    _normalise_events_alert_row,
    _normalise_scim_row,
    _sso_protocol_to_type,
    _sso_row_is_cloud,
    _sso_setting_value,
    _sso_settings_map,
    _string_or_none,
)

_AUDIT_ALERTS_MODULE = "keepercommander.commands.audit_alerts"
_SCIM_MODULE = "keepercommander.commands.scim"
_DOMAIN_MODULE = "keepercommander.commands.domain_management.domain_commands"
_DOMAIN_ALIAS_MODULE = "keepercommander.commands.domain_management.alias_commands"
_AUTOMATOR_MODULE = "keepercommander.commands.automator"
_API_KEYS_MODULE = "keepercommander.commands.enterprise_api_keys"  # pragma: allowlist secret
_SSO_CLOUD_SP_MODULE = "keepercommander.commands.sso_cloud.sp_commands"
_SSO_CLOUD_CONFIG_MODULE = "keepercommander.commands.sso_cloud.config_commands"
_SSO_CLOUD_METADATA_MODULE = "keepercommander.commands.sso_cloud.metadata_commands"
_SSO_CLOUD_MIXIN_MODULE = "keepercommander.commands.sso_cloud.mixin"
_EMAIL_CONFIG_MODULE = "keepercommander.commands.email_commands"


class _IntegrationsDiscoverMixin:
    """Discovery methods for IntegrationsHandler."""

    _get_keeper_params: Any
    _with_keeper_session_refresh: Any
    _discover_command_rows: Any
    _ensure_enterprise_loaded: Any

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
