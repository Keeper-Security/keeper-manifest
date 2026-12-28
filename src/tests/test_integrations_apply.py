"""keeper-integrations-* model and Commander apply wiring tests."""

from __future__ import annotations

import sys
import types
from pathlib import Path
from typing import Any

import pytest

import keeper_manifest.providers.commander_cli as commander_cli
from keeper_manifest.core import ChangeKind, build_plan
from keeper_manifest.core.diff import Change
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.integrations_events_diff import compute_events_diff
from keeper_manifest.core.integrations_identity_diff import compute_identity_diff
from keeper_manifest.core.metadata import encode_marker
from keeper_manifest.core.models_integrations_events import (
    EVENTS_FAMILY,
    EventsAutomationRule,
    EventsManifestV1,
    IntegrationEventRouteV1,
    load_events_manifest,
)
from keeper_manifest.core.models_integrations_identity import (
    IDENTITY_FAMILY,
    IdentityManifestV1,
    load_identity_manifest,
)
from keeper_manifest.providers._commander_handlers import (
    _integrations_helpers as integration_helpers,
)
from keeper_manifest.providers._commander_handlers.integrations import IntegrationsHandler
from keeper_manifest.providers._commander_mixins import integrations as integrations_mixin
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def test_events_route_model_maps_webhook_route() -> None:
    route = IntegrationEventRouteV1(
        uid_ref="route.splunk",
        name="Splunk webhook",
        event_types=["login_failed", "record_shared"],
        webhook_url="https://splunk.example.com/services/collector",
        auth_header="Bearer ${keeper-vault:records:splunk-hec-token}",
        cert_errors="ignore",
    )

    dumped = route.model_dump(mode="python", exclude_none=True)

    assert dumped["event_types"] == ["login_failed", "record_shared"]
    assert dumped["webhook_url"] == "https://splunk.example.com/services/collector"
    assert dumped["cert_errors"] == "ignore"


def test_events_manifest_load_accepts_event_routes() -> None:
    loaded = load_events_manifest(
        {
            "schema": EVENTS_FAMILY,
            "name": "acme-events",
            "event_routes": [
                {
                    "uid_ref": "route.sentinel",
                    "name": "Sentinel webhook",
                    "event_types": ["login_failed"],
                    "webhook_url": "https://sentinel.example.com/hook",
                }
            ],
        }
    )

    assert isinstance(loaded, EventsManifestV1)
    assert loaded.event_routes[0].webhook_url == "https://sentinel.example.com/hook"


def test_events_manifest_uses_automation_rules_name() -> None:
    loaded = load_events_manifest(
        {
            "schema": EVENTS_FAMILY,
            "name": "acme-events",
            "automation_rules": [
                {
                    "uid_ref": "rule.route_login",
                    "name": "Login route",
                    "trigger": "login",
                    "action": "webhook",
                    "endpoint_uid_ref": "route.splunk",
                }
            ],
        }
    )

    assert isinstance(loaded.automation_rules[0], EventsAutomationRule)
    assert loaded.iter_uid_refs()[0] == ("rule.route_login", "events_automation_rule")
    changes = compute_events_diff(loaded, {})
    assert changes[0].resource_type == "events_automation_rule"


def test_commander_apply_events_route_calls_audit_alert(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    add_calls: list[dict[str, Any]] = []
    recipient_calls: list[dict[str, Any]] = []

    class FakeAuditAlertAdd:
        def execute(self, params: object, **kwargs: Any) -> None:
            add_calls.append({"params": params, **kwargs})

    class FakeAuditAlertRecipients:
        def execute(self, params: object, **kwargs: Any) -> None:
            recipient_calls.append({"params": params, **kwargs})

    module = types.ModuleType("keepercommander.commands.audit_alerts")
    module.AuditSettingMixin = types.SimpleNamespace(
        load_settings=lambda params, reload=False: {
            "AuditAlertFilter": [{"id": 43, "alertUid": 901, "name": "Splunk webhook"}]
            if add_calls
            else []
        }
    )
    module.AuditAlertAdd = FakeAuditAlertAdd
    module.AuditAlertRecipients = FakeAuditAlertRecipients
    monkeypatch.setitem(sys.modules, "keepercommander.commands.audit_alerts", module)

    provider = _provider(monkeypatch)
    manifest = EventsManifestV1.model_validate(
        {
            "schema": EVENTS_FAMILY,
            "name": "acme-events",
            "event_routes": [
                {
                    "uid_ref": "route.splunk",
                    "name": "Splunk webhook",
                    "event_types": ["login_failed", "record_shared"],
                    "webhook_url": "https://splunk.example.com/services/collector",
                    "cert_errors": "ignore",
                }
            ],
        }
    )
    changes = compute_events_diff(manifest, {})
    plan = build_plan("acme-events", changes, [row.uid_ref for row in manifest.event_routes])

    outcomes = provider.apply_events_plan(plan, dry_run=False)

    assert [change.kind for change in changes] == [ChangeKind.CREATE]
    assert add_calls == [
        {
            "params": "PARAMS",
            "name": "Splunk webhook",
            "frequency": "1:event",
            "audit_event": ["login_failed", "record_shared"],
            "active": "on",
        }
    ]
    assert recipient_calls == [
        {
            "params": "PARAMS",
            "target": "43",
            "action": "add",
            "name": "Splunk webhook",
            "webhook": "https://splunk.example.com/services/collector",
            "cert_errors": "ignore",
        }
    ]
    assert outcomes[0].action == "create"


def test_commander_apply_events_dry_run_update_delete_and_conflict_paths(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _provider(monkeypatch)
    plan = build_plan(
        "acme-events",
        [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="route.splunk",
                resource_type="events_event_route",
                title="Splunk webhook",
                before={"name": "Splunk webhook"},
                after={
                    "name": "Splunk webhook",
                    "event_types": ["login_failed"],
                    "frequency": "5:minute",
                    "active": False,
                },
            ),
            Change(
                kind=ChangeKind.DELETE,
                uid_ref="alert.old",
                resource_type="events_audit_alert",
                title="Old alert",
                before={"name": "Old alert"},
            ),
            Change(
                kind=ChangeKind.CONFLICT,
                uid_ref="events.conflict",
                resource_type="events_event_route",
                title="Conflict",
                reason="duplicate live events object",
            ),
        ],
        ["route.splunk", "alert.old"],
    )

    outcomes = provider.apply_events_plan(plan, dry_run=True)

    assert [outcome.action for outcome in outcomes] == [
        "would_apply",
        "would_apply",
        "conflict",
    ]
    assert outcomes[0].details["would"] == "audit_alert_edit"
    assert outcomes[0].details["kwargs"] == {
        "frequency": "5:minute",
        "audit_event": ["login_failed"],
        "active": "off",
        "target": "Splunk webhook",
        "name": "Splunk webhook",
    }
    assert outcomes[1].details["would"] == "audit_alert_delete"
    assert outcomes[1].details["kwargs"] == {"target": "Old alert", "force": True}
    assert outcomes[2].details["reason"] == "duplicate live events object"


def test_commander_apply_events_missing_audit_alert_module_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(sys.modules, "keepercommander.commands.audit_alerts", None)
    provider = _provider(monkeypatch)
    manifest = EventsManifestV1.model_validate(
        {
            "schema": EVENTS_FAMILY,
            "name": "acme-events",
            "event_routes": [
                {
                    "uid_ref": "route.missing",
                    "name": "Missing module",
                    "webhook_url": "https://example.test/hook",
                }
            ],
        }
    )
    plan = build_plan(
        "acme-events",
        compute_events_diff(manifest, {}),
        [row.uid_ref for row in manifest.event_routes],
    )

    with pytest.raises(CapabilityError, match="audit-alert apply requires Commander"):
        provider.apply_events_plan(plan, dry_run=False)


def test_discover_events_configuration_raises_on_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class BrokenAuditAlertList:
        def execute(self, params: object, **kwargs: Any) -> None:
            raise RuntimeError(f"boom: {params!r} {kwargs!r}")

    class BrokenApiKeyList:
        def execute(self, params: object, **kwargs: Any) -> None:
            raise RuntimeError(f"boom: {params!r} {kwargs!r}")

    audit_module = types.ModuleType("keepercommander.commands.audit_alerts")
    audit_module.AuditAlertList = BrokenAuditAlertList
    monkeypatch.setitem(sys.modules, "keepercommander.commands.audit_alerts", audit_module)
    api_key_module = types.ModuleType("keepercommander.commands.enterprise_api_keys")
    api_key_module.ApiKeyListCommand = BrokenApiKeyList
    monkeypatch.setitem(sys.modules, "keepercommander.commands.enterprise_api_keys", api_key_module)

    provider = _provider(monkeypatch)

    with pytest.raises(CapabilityError, match="Commander discovery command"):
        provider.discover_events_configuration({})


def test_events_diff_noops_when_alert_exists_in_live_state() -> None:
    manifest = EventsManifestV1.model_validate(
        {
            "schema": EVENTS_FAMILY,
            "name": "acme-events",
            "event_routes": [
                {
                    "uid_ref": "route.splunk",
                    "name": "Splunk webhook",
                    "event_types": ["login_failed"],
                    "webhook_url": "https://splunk.example.com/services/collector",
                }
            ],
        }
    )
    live = {
        "audit_alerts": {
            "Splunk webhook": {
                "uid_ref": "route.splunk",
                "marker": encode_marker(
                    uid_ref="route.splunk",
                    manifest="acme-events",
                    resource_type="events_event_route",
                ),
                "name": "Splunk webhook",
                "event_types": ["login_failed"],
                "webhook_url": "https://splunk.example.com/services/collector",
            }
        }
    }

    changes = compute_events_diff(manifest, live)

    assert [change.kind for change in changes] == [ChangeKind.NOOP]
    assert changes[0].keeper_uid is None


def test_events_diff_duplicate_live_and_allow_delete_paths() -> None:
    manifest = EventsManifestV1.model_validate(
        {
            "schema": EVENTS_FAMILY,
            "name": "acme-events",
            "event_routes": [
                {
                    "uid_ref": "route.same",
                    "name": "Same",
                    "event_types": ["b", "a"],
                    "webhook_url": "https://example.test/hook",
                }
            ],
        }
    )
    live_duplicate = {
        "event_routes": [
            {"uid_ref": "route.same", "name": "Same", "webhook_url": "https://one.test"},
            {"uid_ref": "route.same", "name": "Same", "webhook_url": "https://two.test"},
        ]
    }
    live_orphan = {
        "event_routes": [
            {
                "uid_ref": "route.old",
                "name": "Old",
                "webhook_url": "https://old.test",
                "marker": encode_marker(
                    uid_ref="route.old",
                    manifest="empty",
                    resource_type="events_event_route",
                ),
            }
        ]
    }

    duplicate_changes = compute_events_diff(manifest, live_duplicate)
    delete_changes = compute_events_diff(
        EventsManifestV1.model_validate({"schema": EVENTS_FAMILY, "name": "empty"}),
        live_orphan,
        allow_delete=True,
    )

    conflict = next(change for change in duplicate_changes if change.kind is ChangeKind.CONFLICT)
    delete = next(change for change in delete_changes if change.kind is ChangeKind.DELETE)
    assert conflict.reason == "duplicate live events object key: event_routes:route.same"
    assert conflict.before == {"key": "event_routes:route.same", "count": 2}
    assert delete.uid_ref == "route.old"


def test_identity_manifest_load_accepts_scim_and_api_keys() -> None:
    loaded = load_identity_manifest(
        {
            "schema": IDENTITY_FAMILY,
            "domains": [{"name": "acme.example.com", "verified": True, "primary": True}],
            "scim": [
                {
                    "uid_ref": "id.scim.okta",
                    "name": "Okta workforce",
                    "provider": "okta",
                    "node_id": "12345",
                    "prefix": "OKTA-",
                    "unique_groups": True,
                }
            ],
            "api_keys": [
                {
                    "uid_ref": "id.api.okta",
                    "name": "Okta API",
                    "roles": [{"name": "SIEM", "action": "read"}],
                    "expires": "30d",
                }
            ],
        }
    )

    assert isinstance(loaded, IdentityManifestV1)
    assert loaded.scim[0].node_id == "12345"
    assert loaded.api_keys[0].roles[0].commander_spec() == "SIEM:1"


def test_commander_apply_identity_domain_aliases_when_verified(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    domain_calls: list[dict[str, Any]] = []
    alias_calls: list[tuple[str, dict[str, Any]]] = []

    class FakeReserveDomain:
        def execute(self, params: object, **kwargs: Any) -> str:
            domain_calls.append({"params": params, **kwargs})
            return '{"domain": "acme.example.com", "action": "add"}'

    class FakeCreateAlias:
        def execute(self, params: object, **kwargs: Any) -> str:
            alias_calls.append(("create", {"params": params, **kwargs}))
            return '{"ok": true}'

    class FakeDeleteAlias:
        def execute(self, params: object, **kwargs: Any) -> str:
            alias_calls.append(("delete", {"params": params, **kwargs}))
            return '{"ok": true}'

    domain_module = types.ModuleType("keepercommander.commands.domain_management.domain_commands")
    domain_module.ReserveDomainCommand = FakeReserveDomain
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.domain_management.domain_commands",
        domain_module,
    )
    alias_module = types.ModuleType("keepercommander.commands.domain_management.alias_commands")
    alias_module.CreateDomainAliasCommand = FakeCreateAlias
    alias_module.DeleteDomainAliasCommand = FakeDeleteAlias
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.domain_management.alias_commands",
        alias_module,
    )

    provider = _provider(monkeypatch)
    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="acme.example.com",
        resource_type="identity_domain",
        title="acme.example.com",
        before={
            "name": "acme.example.com",
            "verified": True,
            "aliases": ["old.example.com"],
        },
        after={
            "name": "acme.example.com",
            "verified": True,
            "aliases": ["mail.example.com"],
        },
    )
    plan = build_plan("acme-identity", [change], ["acme.example.com"])

    outcomes = provider.apply_identity_plan(plan, dry_run=False)

    assert domain_calls == [
        {
            "params": "PARAMS",
            "action": "add",
            "domain": "acme.example.com",
            "format": "json",
        }
    ]
    assert alias_calls == [
        (
            "create",
            {
                "params": "PARAMS",
                "domain": "acme.example.com",
                "alias": ["mail.example.com"],
                "format": "json",
            },
        ),
        (
            "delete",
            {
                "params": "PARAMS",
                "domain": "acme.example.com",
                "alias": ["old.example.com"],
                "format": "json",
                "force": True,
            },
        ),
    ]
    assert [outcome.action for outcome in outcomes] == ["update"]


def test_commander_apply_identity_calls_domain_scim_and_api_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    domain_calls: list[dict[str, Any]] = []
    scim_calls: list[dict[str, Any]] = []
    api_key_calls: list[dict[str, Any]] = []

    class FakeReserveDomain:
        def execute(self, params: object, **kwargs: Any) -> str:
            domain_calls.append({"params": params, **kwargs})
            return '{"domain": "acme.example.com", "action": "add"}'

    class FakeScimCreate:
        def execute(self, params: object, **kwargs: Any) -> dict[str, Any]:
            scim_calls.append({"params": params, **kwargs})
            return {"scim_id": 456, "scim_url": "https://keeper.example/scim/456"}

    class FakeGenerate:
        def execute(self, params: object, **kwargs: Any) -> str:
            api_key_calls.append({"params": params, **kwargs})
            return '{"token_id": 789, "token": "secret"}'

    class FakeRevoke:
        def execute(self, params: object, **kwargs: Any) -> None:
            raise AssertionError(f"unexpected revoke: {params!r} {kwargs!r}")

    domain_module = types.ModuleType("keepercommander.commands.domain_management.domain_commands")
    domain_module.ReserveDomainCommand = FakeReserveDomain
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.domain_management.domain_commands",
        domain_module,
    )
    scim_module = types.ModuleType("keepercommander.commands.scim")
    scim_module.ScimCreateCommand = FakeScimCreate
    monkeypatch.setitem(sys.modules, "keepercommander.commands.scim", scim_module)
    api_key_module = types.ModuleType("keepercommander.commands.enterprise_api_keys")
    api_key_module.ApiKeyGenerateCommand = FakeGenerate
    api_key_module.ApiKeyRevokeCommand = FakeRevoke
    monkeypatch.setitem(sys.modules, "keepercommander.commands.enterprise_api_keys", api_key_module)

    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins.enterprise_api_key."
        "_ensure_keepercommander_version_for_apply",
        lambda: None,
    )

    provider = _provider(monkeypatch)
    manifest = IdentityManifestV1.model_validate(
        {
            "schema": IDENTITY_FAMILY,
            "domains": [{"name": "acme.example.com", "verified": True, "primary": True}],
            "scim": [
                {
                    "uid_ref": "id.scim.okta",
                    "name": "Okta workforce",
                    "provider": "okta",
                    "node_id": "12345",
                    "prefix": "OKTA-",
                    "unique_groups": True,
                }
            ],
            "api_keys": [
                {
                    "uid_ref": "id.api.okta",
                    "name": "Okta API",
                    "roles": [{"name": "SIEM", "action": "read"}],
                    "expires": "30d",
                }
            ],
        }
    )
    changes = compute_identity_diff(manifest, {})
    order = [domain.name for domain in manifest.domains]
    order.extend(uid_ref for uid_ref, _kind in manifest.iter_uid_refs())
    plan = build_plan("acme-identity", changes, order)

    outcomes = provider.apply_identity_plan(plan, dry_run=False)

    assert domain_calls == [
        {
            "params": "PARAMS",
            "action": "add",
            "domain": "acme.example.com",
            "format": "json",
        }
    ]
    assert scim_calls == [
        {
            "params": "PARAMS",
            "node": "12345",
            "prefix": "OKTA-",
            "unique_groups": "on",
        }
    ]
    assert api_key_calls == [
        {
            "params": "PARAMS",
            "name": "Okta API",
            "integrations": "SIEM:1",
            "expires": "30d",
            "format": "json",
        }
    ]
    assert [outcome.action for outcome in outcomes] == ["create", "create", "create"]


def test_commander_apply_identity_sso_provider_create_sets_and_uploads_metadata(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.chdir(tmp_path)
    calls: list[tuple[str, dict[str, Any]]] = []

    class FakeSsoCreate:
        def execute(self, params: object, **kwargs: Any) -> None:
            calls.append(("create", {"params": params, **kwargs}))

    class FakeSsoSet:
        def execute(self, params: object, **kwargs: Any) -> None:
            calls.append(("set", {"params": params, **kwargs}))

    class FakeSsoUpload:
        def execute(self, params: object, **kwargs: Any) -> None:
            calls.append(("upload", {"params": params, **kwargs}))

    class FakeSsoDelete:
        def execute(self, params: object, **kwargs: Any) -> None:
            raise AssertionError(f"unexpected delete: {params!r} {kwargs!r}")

    class FakeSsoMixin:
        def find_sso_service(self, _params: object, _target: str) -> dict[str, Any]:
            return {"sso_service_provider_id": 999}

    class FakeParams:
        def __init__(self) -> None:
            self.enterprise = {
                "nodes": [{"node_id": 12345, "parent_id": 0, "data": {"displayname": "Root"}}]
            }

    sp_module = types.ModuleType("keepercommander.commands.sso_cloud.sp_commands")
    sp_module.SsoCloudCreateCommand = FakeSsoCreate
    sp_module.SsoCloudDeleteCommand = FakeSsoDelete
    config_module = types.ModuleType("keepercommander.commands.sso_cloud.config_commands")
    config_module.SsoCloudSetCommand = FakeSsoSet
    metadata_module = types.ModuleType("keepercommander.commands.sso_cloud.metadata_commands")
    metadata_module.SsoCloudUploadMetadataCommand = FakeSsoUpload
    mixin_module = types.ModuleType("keepercommander.commands.sso_cloud.mixin")
    mixin_module.SsoCloudMixin = FakeSsoMixin
    api_module = types.ModuleType("keepercommander.api")
    api_module.query_enterprise = lambda *_args, **_kwargs: None

    monkeypatch.setitem(sys.modules, "keepercommander.commands.sso_cloud.sp_commands", sp_module)
    monkeypatch.setitem(
        sys.modules, "keepercommander.commands.sso_cloud.config_commands", config_module
    )
    monkeypatch.setitem(
        sys.modules, "keepercommander.commands.sso_cloud.metadata_commands", metadata_module
    )
    monkeypatch.setitem(sys.modules, "keepercommander.commands.sso_cloud.mixin", mixin_module)
    monkeypatch.setitem(sys.modules, "keepercommander.api", api_module)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins.integrations._ensure_keepercommander_version_for_apply",
        lambda: None,
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins.integrations._ensure_enterprise_loaded",
        lambda _provider: None,
    )

    provider = _provider(monkeypatch)
    params = FakeParams()
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)

    metadata_path = tmp_path / "idp.xml"
    metadata_path.write_text("<xml/>", encoding="utf-8")

    plan = build_plan(
        "acme-identity",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="id.sso.acme",
                resource_type="identity_sso_provider",
                title="Acme SSO",
                after={
                    "name": "Acme SSO",
                    "entity_id": "https://idp.example/saml",
                    "metadata_url": "idp.xml",
                    "type": "saml",
                },
            )
        ],
        ["id.sso.acme"],
    )

    outcomes = provider.apply_identity_plan(plan, dry_run=False)

    assert calls == [
        (
            "create",
            {
                "params": params,
                "name": "Acme SSO",
                "node": "12345",
                "idp_type": "generic",
                "format": "json",
            },
        ),
        (
            "set",
            {
                "params": params,
                "target": "999",
                "setting": ["sso_idp_entity_id=https://idp.example/saml"],
            },
        ),
        ("upload", {"params": params, "target": "999", "file": str(metadata_path)}),
    ]
    assert [outcome.action for outcome in outcomes] == ["create"]


def test_commander_apply_identity_sso_provider_rejects_oidc(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _provider(monkeypatch)
    plan = build_plan(
        "acme-identity",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="id.sso.oidc",
                resource_type="identity_sso_provider",
                title="OIDC SSO",
                after={
                    "name": "OIDC SSO",
                    "entity_id": "https://idp.example/oidc",
                    "metadata_url": "/tmp/metadata.xml",
                    "type": "oidc",
                },
            )
        ],
        ["id.sso.oidc"],
    )

    with pytest.raises(CapabilityError, match="only supports SAML"):
        provider.apply_identity_plan(plan, dry_run=True)


def test_commander_apply_identity_dry_run_domain_scim_automator_paths(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _provider(monkeypatch)
    plan = build_plan(
        "acme-identity",
        [
            Change(
                kind=ChangeKind.DELETE,
                uid_ref="acme.example.com",
                resource_type="identity_domain",
                title="acme.example.com",
                before={"name": "acme.example.com"},
            ),
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="id.scim.okta",
                resource_type="identity_scim",
                title="Okta",
                keeper_uid="456",
                after={"prefix": "OKTA-", "unique_groups": False},
            ),
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="id.auto.device",
                resource_type="identity_automator",
                title="Device automator",
                after={
                    "name": "Device automator",
                    "node_id": "12345",
                    "url": "https://automator.example.test",
                    "skills": ["device"],
                },
            ),
        ],
        ["acme.example.com", "id.scim.okta", "id.auto.device"],
    )

    outcomes = provider.apply_identity_plan(plan, dry_run=True)

    assert [outcome.details["would"] for outcome in outcomes] == [
        "scim_edit",
        "automator_create",
        "domain_reserve_delete",
    ]
    assert outcomes[0].details["kwargs"] == {
        "target": "456",
        "prefix": "OKTA-",
        "unique_groups": "off",
    }
    assert outcomes[1].details["kwargs"] == {
        "name": "Device automator",
        "node": "12345",
    }
    assert outcomes[2].details["kwargs"] == {
        "action": "delete",
        "domain": "acme.example.com",
        "format": "json",
        "force": True,
    }


def test_commander_apply_identity_scim_create_without_node_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _provider(monkeypatch)
    plan = build_plan(
        "acme-identity",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="id.scim.no-node",
                resource_type="identity_scim",
                title="No node",
                after={"name": "No node", "provider": "okta"},
            )
        ],
        ["id.scim.no-node"],
    )

    with pytest.raises(CapabilityError, match="SCIM create requires"):
        provider.apply_identity_plan(plan, dry_run=False)


def _install_fake_scim_edit(
    monkeypatch: pytest.MonkeyPatch,
    scim_calls: list[dict[str, Any]],
) -> CommanderCliProvider:
    params = types.SimpleNamespace(enterprise={"scims": [{"scim_id": 456, "node_id": 100}]})

    def _qe(p: Any, tree_key: Any = None) -> None:
        del tree_key
        p.enterprise = {"scims": [{"scim_id": 456, "node_id": 100}]}

    class FakeScimEdit:
        def execute(self, p: object, **kwargs: Any) -> dict[str, Any]:
            scim_calls.append({"params": p, **kwargs})
            return {"scim_id": 456}

    scim_module = types.ModuleType("keepercommander.commands.scim")
    scim_module.api = types.SimpleNamespace(qe=_qe)
    scim_module.find_scim = lambda p, _target: p.enterprise["scims"][0]
    scim_module.ScimEditCommand = FakeScimEdit
    monkeypatch.setitem(sys.modules, "keepercommander.commands.scim", scim_module)
    provider = _provider(monkeypatch)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    return provider


@pytest.mark.parametrize("dry_run", [True, False])
def test_commander_apply_identity_scim_edit_clears_removed_prefix(
    monkeypatch: pytest.MonkeyPatch,
    dry_run: bool,
) -> None:
    scim_calls: list[dict[str, Any]] = []
    provider = _install_fake_scim_edit(monkeypatch, scim_calls)
    plan = build_plan(
        "acme-identity",
        [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="id.scim.okta",
                resource_type="identity_scim",
                title="Okta workforce",
                keeper_uid="456",
                # _field_delta emits None for keys removed from the desired manifest.
                before={"prefix": "role_"},
                after={"prefix": None},
            )
        ],
        ["id.scim.okta"],
    )

    outcomes = provider.apply_identity_plan(plan, dry_run=dry_run)

    assert len(outcomes) == 1
    assert outcomes[0].details["kwargs"]["prefix"] == ""
    assert outcomes[0].details["kwargs"]["target"] == "456"
    if dry_run:
        assert scim_calls == []
    else:
        assert len(scim_calls) == 1
        assert scim_calls[0]["target"] == "456"
        assert scim_calls[0]["prefix"] == ""


def test_commander_apply_identity_scim_edit_unique_groups_preserves_prefix(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scim_calls: list[dict[str, Any]] = []
    provider = _install_fake_scim_edit(monkeypatch, scim_calls)
    plan = build_plan(
        "acme-identity",
        [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="id.scim.okta",
                resource_type="identity_scim",
                title="Okta workforce",
                keeper_uid="456",
                before={"prefix": "role_", "unique_groups": False},
                after={"unique_groups": True},
            )
        ],
        ["id.scim.okta"],
    )

    provider.apply_identity_plan(plan, dry_run=False)

    assert len(scim_calls) == 1
    assert scim_calls[0]["target"] == "456"
    assert scim_calls[0]["unique_groups"] == "on"
    assert scim_calls[0]["prefix"] == "role_"


def test_commander_apply_identity_scim_edit_unique_groups_does_not_inject_empty_prefix(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scim_calls: list[dict[str, Any]] = []
    provider = _install_fake_scim_edit(monkeypatch, scim_calls)
    plan = build_plan(
        "acme-identity",
        [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="id.scim.okta",
                resource_type="identity_scim",
                title="Okta workforce",
                keeper_uid="456",
                before={"unique_groups": False},
                after={"unique_groups": True},
            )
        ],
        ["id.scim.okta"],
    )

    provider.apply_identity_plan(plan, dry_run=False)

    assert len(scim_calls) == 1
    assert scim_calls[0]["target"] == "456"
    assert scim_calls[0]["unique_groups"] == "on"
    assert "prefix" not in scim_calls[0]


def test_commander_apply_identity_scim_edit_passes_non_empty_prefix_unchanged(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scim_calls: list[dict[str, Any]] = []
    provider = _install_fake_scim_edit(monkeypatch, scim_calls)
    plan = build_plan(
        "acme-identity",
        [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="id.scim.okta",
                resource_type="identity_scim",
                title="Okta workforce",
                keeper_uid="456",
                before={"prefix": "old_"},
                after={"prefix": "new_"},
            )
        ],
        ["id.scim.okta"],
    )

    provider.apply_identity_plan(plan, dry_run=False)

    assert len(scim_calls) == 1
    assert scim_calls[0]["target"] == "456"
    assert scim_calls[0]["prefix"] == "new_"


def test_commander_apply_identity_missing_domain_module_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.domain_management.domain_commands",
        None,
    )
    provider = _provider(monkeypatch)
    manifest = IdentityManifestV1.model_validate(
        {
            "schema": IDENTITY_FAMILY,
            "domains": [{"name": "missing.example.com", "verified": True}],
        }
    )
    plan = build_plan(
        "acme-identity",
        compute_identity_diff(manifest, {}),
        [domain.name for domain in manifest.domains],
    )

    with pytest.raises(CapabilityError, match="domain reserve requires Commander"):
        provider.apply_identity_plan(plan, dry_run=False)


def test_commander_apply_integration_api_key_update_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _provider(monkeypatch)
    plan = build_plan(
        "acme-events",
        [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="events.api.immutable",
                resource_type="events_api_key",
                title="Immutable API key",
                before={"name": "Old API", "expires": "30d"},
                after={"name": "New API", "expires": "1y"},
            )
        ],
        ["events.api.immutable"],
    )

    with pytest.raises(CapabilityError, match="integration API keys are immutable"):
        provider.apply_events_plan(plan, dry_run=True)


def test_discover_identity_configuration_returns_scim_endpoints(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeScimList:
        def execute(self, params: object, **kwargs: Any) -> str:
            assert params == "PARAMS"
            assert kwargs == {"format": "json"}
            return """
            [
              {
                "scim_id": 456,
                "node_name": "Root",
                "node_id": 12345,
                "prefix": "OKTA-",
                "status": "active",
                "last_synced": ""
              }
            ]
            """

    class FakeApiKeyList:
        def execute(self, params: object, **kwargs: Any) -> str:
            assert params == "PARAMS"
            assert kwargs == {"format": "json"}
            return "[]"

    class FakeSsoList:
        def execute(self, params: object, **kwargs: Any) -> str:
            assert params == "PARAMS"
            assert kwargs == {"format": "json"}
            return """
            [
              {
                "sp_id": 99,
                "name": "Acme SSO",
                "node_id": 1,
                "node_name": "Root",
                "active": true,
                "is_cloud": true
              }
            ]
            """

    class FakeSetting:
        def __init__(self, name: str, value: str) -> None:
            self.settingName = name
            self.value = value

    class FakeConfig:
        protocol = "SAML2"
        ssoCloudSettingValue = [
            FakeSetting("sso_idp_entity_id", "https://idp.example/saml"),
            FakeSetting("sso_idp_metadata_filename", "idp.xml"),
        ]

    class FakeSsoMixin:
        def get_selected_configuration(self, _params: object, _sp_id: int) -> FakeConfig:
            return FakeConfig()

    scim_module = types.ModuleType("keepercommander.commands.scim")
    scim_module.ScimListCommand = FakeScimList
    monkeypatch.setitem(sys.modules, "keepercommander.commands.scim", scim_module)
    api_key_module = types.ModuleType("keepercommander.commands.enterprise_api_keys")
    api_key_module.ApiKeyListCommand = FakeApiKeyList
    monkeypatch.setitem(sys.modules, "keepercommander.commands.enterprise_api_keys", api_key_module)
    sso_sp_module = types.ModuleType("keepercommander.commands.sso_cloud.sp_commands")
    sso_sp_module.SsoCloudListCommand = FakeSsoList
    monkeypatch.setitem(
        sys.modules, "keepercommander.commands.sso_cloud.sp_commands", sso_sp_module
    )
    sso_mixin_module = types.ModuleType("keepercommander.commands.sso_cloud.mixin")
    sso_mixin_module.SsoCloudMixin = FakeSsoMixin
    monkeypatch.setitem(sys.modules, "keepercommander.commands.sso_cloud.mixin", sso_mixin_module)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins.integrations._ensure_enterprise_loaded",
        lambda _provider: None,
    )

    provider = _provider(monkeypatch)
    result = provider.discover_identity_configuration({})

    assert result["api_keys"] == {}
    assert result["scim_endpoints"] == {
        "456": {
            "keeper_uid": "456",
            "last_synced": "",
            "node_id": "12345",
            "node_name": "Root",
            "prefix": "OKTA-",
            "scim_id": "456",
            "status": "active",
            "uid_ref": "456",
        }
    }
    assert result["sso_providers"] == {
        "99": {
            "entity_id": "https://idp.example/saml",
            "keeper_uid": "99",
            "metadata_url": "idp.xml",
            "name": "Acme SSO",
            "type": "saml",
            "uid_ref": "Acme SSO",
        }
    }


def _provider(monkeypatch: pytest.MonkeyPatch) -> CommanderCliProvider:
    monkeypatch.setattr(
        commander_cli, "resolve_safe_keeper_executable", lambda _bin: "/usr/bin/keeper"
    )
    provider = CommanderCliProvider(folder_uid=None)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: "PARAMS")
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda fn: fn())
    return provider


def test_discover_events_configuration_normalises_alerts_and_api_keys(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeAuditAlertList:
        def execute(self, params: object, **kwargs: Any) -> str:
            assert params == "PARAMS"
            assert kwargs == {"format": "json"}
            return """
            {
              "alerts": {
                "1": {
                  "id": 321,
                  "alertUid": 901,
                  "name": "Splunk webhook",
                  "events": "login_failed\\nrecord_shared",
                  "frequency": "5:minute",
                  "active": "off",
                  "occurrences": 3
                }
              }
            }
            """

    class FakeApiKeyList:
        def execute(self, params: object, **kwargs: Any) -> list[Any]:
            assert params == "PARAMS"
            assert kwargs == {"format": "json"}
            return [
                {
                    "enterprisePublicApiTokenId": 777,
                    "name": "Splunk API",
                    "roles": [
                        {"apiIntegrationTypeName": "siem", "actionType": "read-write"},
                        "cspm:1",
                    ],
                    "status": "active",
                }
            ]

    audit_module = types.ModuleType("keepercommander.commands.audit_alerts")
    audit_module.AuditAlertList = FakeAuditAlertList
    monkeypatch.setitem(sys.modules, "keepercommander.commands.audit_alerts", audit_module)
    api_key_module = types.ModuleType("keepercommander.commands.enterprise_api_keys")
    api_key_module.ApiKeyListCommand = FakeApiKeyList
    monkeypatch.setitem(sys.modules, "keepercommander.commands.enterprise_api_keys", api_key_module)

    provider = _provider(monkeypatch)
    result = provider.discover_events_configuration(
        {
            "event_routes": [
                {
                    "uid_ref": "route.splunk",
                    "name": "Splunk webhook",
                    "webhook_url": "https://splunk.example/hook",
                }
            ],
            "api_keys": [{"uid_ref": "api.splunk", "name": "Splunk API"}],
        }
    )

    assert result["audit_alerts"]["Splunk webhook"]["uid_ref"] == "route.splunk"
    assert result["audit_alerts"]["Splunk webhook"]["keeper_uid"] == "321"
    assert result["audit_alerts"]["Splunk webhook"]["event_types"] == [
        "login_failed",
        "record_shared",
    ]
    assert result["audit_alerts"]["Splunk webhook"]["active"] is False
    assert result["api_keys"]["777"]["uid_ref"] == "api.splunk"
    assert result["api_keys"]["777"]["roles"] == [
        {"name": "CSPM", "action": "read"},
        {"name": "SIEM", "action": "read_write"},
    ]


def test_commander_apply_identity_automator_create_edit_and_delete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []

    live_automators: list[Any] = [types.SimpleNamespace(automatorId=777, name="Old automator")]

    class FakeCreate:
        def execute(self, params: object, **kwargs: Any) -> None:
            calls.append(("create", {"params": params, **kwargs}))
            live_automators.append(
                types.SimpleNamespace(automatorId=778, name=str(kwargs.get("name") or ""))
            )

    class FakeEdit:
        def execute(self, params: object, **kwargs: Any) -> None:
            calls.append(("edit", {"params": params, **kwargs}))

    class FakeDelete:
        def execute(self, params: object, **kwargs: Any) -> None:
            calls.append(("delete", {"params": params, **kwargs}))
            live_automators[:] = [
                row for row in live_automators if str(row.automatorId) != str(kwargs.get("target"))
            ]

    params = types.SimpleNamespace(automators=live_automators)
    automator_module = types.ModuleType("keepercommander.commands.automator")
    automator_module.AutomatorCreateCommand = FakeCreate
    automator_module.AutomatorEditCommand = FakeEdit
    automator_module.AutomatorDeleteCommand = FakeDelete
    automator_module.AutomatorMixin = types.SimpleNamespace(
        ensure_loaded=lambda p, reload=False: None
    )
    monkeypatch.setitem(sys.modules, "keepercommander.commands.automator", automator_module)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins.integrations."
        "_ensure_keepercommander_version_for_apply",
        lambda: None,
    )

    provider = _provider(monkeypatch)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    plan = build_plan(
        "acme-identity",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="id.auto.device",
                resource_type="identity_automator",
                title="Device automator",
                after={
                    "name": "Device automator",
                    "node_id": "12345",
                    "url": "https://automator.example.test",
                    "skills": ["device", "team"],
                },
            ),
            Change(
                kind=ChangeKind.DELETE,
                uid_ref="id.auto.old",
                resource_type="identity_automator",
                title="Old automator",
                keeper_uid="777",
                before={"name": "Old automator"},
            ),
        ],
        ["id.auto.device", "id.auto.old"],
    )
    plan.allow_delete = True

    outcomes = provider.apply_identity_plan(plan, dry_run=False)

    assert calls == [
        ("create", {"params": params, "name": "Device automator", "node": "12345"}),
        (
            "edit",
            {
                "params": params,
                "target": "778",
                "name": "Device automator",
                "url": "https://automator.example.test",
                "skill": ["device", "team"],
            },
        ),
        ("delete", {"params": params, "target": "777", "force": True}),
    ]
    assert [outcome.action for outcome in outcomes] == ["create", "delete"]


def test_commander_apply_events_audit_alert_live_create_adds_notify_emails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    add_calls: list[dict[str, Any]] = []
    recipient_calls: list[dict[str, Any]] = []

    class FakeAuditAlertAdd:
        def execute(self, params: object, **kwargs: Any) -> None:
            add_calls.append({"params": params, **kwargs})

    class FakeAuditAlertRecipients:
        def execute(self, params: object, **kwargs: Any) -> None:
            recipient_calls.append({"params": params, **kwargs})

    module = types.ModuleType("keepercommander.commands.audit_alerts")
    module.AuditSettingMixin = types.SimpleNamespace(
        load_settings=lambda params, reload=False: {
            "AuditAlertFilter": [{"id": 43, "alertUid": 901, "name": "Admin changes"}]
            if add_calls
            else []
        }
    )
    module.AuditAlertAdd = FakeAuditAlertAdd
    module.AuditAlertRecipients = FakeAuditAlertRecipients
    monkeypatch.setitem(sys.modules, "keepercommander.commands.audit_alerts", module)

    provider = _provider(monkeypatch)
    plan = build_plan(
        "acme-events",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="events.alert.admin",
                resource_type="events_audit_alert",
                title="Admin changes",
                after={
                    "name": "Admin changes",
                    "event_types": ["enterprise_setting_change"],
                    "notify_emails": ["soc@example.com", "admin@example.com"],
                },
            )
        ],
        ["events.alert.admin"],
    )

    outcomes = provider.apply_events_plan(plan, dry_run=False)

    assert add_calls == [
        {
            "params": "PARAMS",
            "name": "Admin changes",
            "frequency": "1:event",
            "audit_event": ["enterprise_setting_change"],
            "active": "on",
        }
    ]
    assert recipient_calls == [
        {
            "params": "PARAMS",
            "target": "43",
            "action": "add",
            "name": "soc@example.com",
            "email": "soc@example.com",
        },
        {
            "params": "PARAMS",
            "target": "43",
            "action": "add",
            "name": "admin@example.com",
            "email": "admin@example.com",
        },
    ]
    assert outcomes[0].action == "create"


def test_commander_apply_identity_dry_run_remaining_domain_scim_automator_paths(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _provider(monkeypatch)
    plan = build_plan(
        "acme-identity",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="unverified.example.com",
                resource_type="identity_domain",
                title="unverified.example.com",
                after={"name": "unverified.example.com", "verified": False},
            ),
            Change(
                kind=ChangeKind.DELETE,
                uid_ref="id.scim.old",
                resource_type="identity_scim",
                title="Old SCIM",
                keeper_uid="456",
                before={"name": "Old SCIM"},
            ),
            Change(
                kind=ChangeKind.DELETE,
                uid_ref="id.auto.old",
                resource_type="identity_automator",
                title="Old automator",
                keeper_uid="777",
                before={"name": "Old automator"},
            ),
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="id.auto.device",
                resource_type="identity_automator",
                title="Device automator",
                keeper_uid="888",
                after={
                    "name": "Device automator",
                    "url": "https://automator.example.test",
                    "skills": ["device"],
                },
            ),
        ],
        ["unverified.example.com", "id.scim.old", "id.auto.old", "id.auto.device"],
    )

    outcomes = provider.apply_identity_plan(plan, dry_run=True)
    by_would = {outcome.details["would"]: outcome for outcome in outcomes}

    assert set(by_would) == {
        "domain_reserve_token",
        "scim_delete",
        "automator_delete",
        "automator_edit",
    }
    assert by_would["domain_reserve_token"].details["kwargs"] == {
        "action": "token",
        "domain": "unverified.example.com",
        "format": "json",
    }
    assert by_would["scim_delete"].details["kwargs"] == {"target": "456", "force": True}
    assert by_would["automator_delete"].details["kwargs"] == {
        "target": "777",
        "force": True,
    }
    assert by_would["automator_edit"].details["kwargs"] == {
        "target": "888",
        "name": "Device automator",
        "url": "https://automator.example.test",
        "skill": ["device"],
    }


def test_commander_apply_events_and_identity_declaration_only_rows_noop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _provider(monkeypatch)
    events_plan = build_plan(
        "acme-events",
        [
            Change(
                kind=ChangeKind.SKIP,
                uid_ref="events.declared",
                resource_type="events_metadata",
                title="metadata",
                reason="metadata only",
            )
        ],
        ["events.declared"],
    )
    identity_plan = build_plan(
        "acme-identity",
        [
            Change(
                kind=ChangeKind.NOOP,
                uid_ref="identity.declared",
                resource_type="identity_metadata",
                title="metadata",
                reason="same",
            )
        ],
        ["identity.declared"],
    )

    events_outcomes = provider.apply_events_plan(events_plan, dry_run=True)
    identity_outcomes = provider.apply_identity_plan(identity_plan, dry_run=False)

    assert events_outcomes[0].action == "noop"
    assert events_outcomes[0].details == {
        "dry_run": True,
        "skipped": "skip",
        "reason": "metadata only",
    }
    assert identity_outcomes[0].action == "noop"
    assert identity_outcomes[0].details == {
        "dry_run": False,
        "skipped": "noop",
        "reason": "same",
    }


def test_commander_apply_events_live_delete_paths_and_audit_alert_update_dry_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    delete_calls: list[dict[str, Any]] = []

    class FakeAuditAlertDelete:
        def execute(self, params: object, **kwargs: Any) -> None:
            delete_calls.append({"params": params, **kwargs})

    module = types.ModuleType("keepercommander.commands.audit_alerts")
    module.AuditSettingMixin = types.SimpleNamespace(
        get_alert_configuration=lambda params, target: {
            "id": int(target),
            "alertUid": 901,
            "marker": encode_marker(
                uid_ref="route.old" if target == "12" else "events.alert.old",
                manifest="acme-events",
                resource_type="events_event_route" if target == "12" else "events_audit_alert",
            ),
        }
    )
    module.AuditSettingMixin.load_settings = lambda params, reload=False: {
        "AuditAlertFilter": [
            module.AuditSettingMixin.get_alert_configuration(params, target)
            for target in ("12", "13")
        ]
    }
    module.AuditAlertDelete = FakeAuditAlertDelete
    monkeypatch.setitem(sys.modules, "keepercommander.commands.audit_alerts", module)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins.integrations."
        "_ensure_keepercommander_version_for_apply",
        lambda: None,
    )
    provider = _provider(monkeypatch)
    delete_plan = build_plan(
        "acme-events",
        [
            Change(
                kind=ChangeKind.DELETE,
                uid_ref="route.old",
                resource_type="events_event_route",
                title="Old route",
                keeper_uid="12",
                manifest_name="acme-events",
                before={"name": "Old route"},
            ),
            Change(
                kind=ChangeKind.DELETE,
                uid_ref="events.alert.old",
                resource_type="events_audit_alert",
                title="Old alert",
                keeper_uid="13",
                manifest_name="acme-events",
                before={"name": "Old alert"},
            ),
        ],
        ["route.old", "events.alert.old"],
    )
    delete_plan.allow_delete = True

    outcomes = provider.apply_events_plan(delete_plan, dry_run=False)

    assert sorted(delete_calls, key=lambda call: call["target"]) == [
        {"params": "PARAMS", "target": "12", "force": True},
        {"params": "PARAMS", "target": "13", "force": True},
    ]
    assert [outcome.action for outcome in outcomes] == ["delete", "delete"]

    update_plan = build_plan(
        "acme-events",
        [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="events.alert.admin",
                resource_type="events_audit_alert",
                title="Admin changes",
                after={"name": "Admin changes", "event_types": ["enterprise_setting_change"]},
            )
        ],
        ["events.alert.admin"],
    )

    dry_run = provider.apply_events_plan(update_plan, dry_run=True)

    assert dry_run[0].details == {
        "dry_run": True,
        "would": "audit_alert_edit",
        "kwargs": {
            "audit_event": ["enterprise_setting_change"],
            "name": "Admin changes",
            "target": "Admin changes",
        },
    }


def test_commander_apply_identity_live_domain_and_scim_delete_edit_paths(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    domain_calls: list[dict[str, Any]] = []
    scim_delete_calls: list[dict[str, Any]] = []
    scim_edit_calls: list[dict[str, Any]] = []

    class FakeReserveDomain:
        def execute(self, params: object, **kwargs: Any) -> None:
            domain_calls.append({"params": params, **kwargs})

    class FakeScimDelete:
        def execute(self, params: object, **kwargs: Any) -> None:
            scim_delete_calls.append({"params": params, **kwargs})
            native_enterprise["scims"] = [
                row
                for row in native_enterprise["scims"]
                if str(row.get("scim_id")) != str(kwargs.get("target"))
            ]

    class FakeScimEdit:
        def execute(self, params: object, **kwargs: Any) -> None:
            scim_edit_calls.append({"params": params, **kwargs})

    domain_module = types.ModuleType("keepercommander.commands.domain_management.domain_commands")
    domain_module.ReserveDomainCommand = FakeReserveDomain
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.domain_management.domain_commands",
        domain_module,
    )
    scim_module = types.ModuleType("keepercommander.commands.scim")
    scim_module.ScimDeleteCommand = FakeScimDelete
    scim_module.ScimEditCommand = FakeScimEdit
    from keepercommander.commands.scim import find_scim

    params = types.SimpleNamespace(
        enterprise={"scims": [{"scim_id": 456, "node_id": 100}, {"scim_id": 457, "node_id": 101}]}
    )
    native_enterprise = params.enterprise
    scim_module.api = types.SimpleNamespace(
        qe=lambda p, tree_key=None: setattr(p, "enterprise", native_enterprise)
    )
    scim_module.find_scim = find_scim
    monkeypatch.setitem(sys.modules, "keepercommander.commands.scim", scim_module)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins.integrations."
        "_ensure_keepercommander_version_for_apply",
        lambda: None,
    )
    provider = _provider(monkeypatch)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    plan = build_plan(
        "acme-identity",
        [
            Change(
                kind=ChangeKind.DELETE,
                uid_ref="old.example.com",
                resource_type="identity_domain",
                title="old.example.com",
                before={"name": "old.example.com"},
            ),
            Change(
                kind=ChangeKind.DELETE,
                uid_ref="id.scim.old",
                resource_type="identity_scim",
                title="Old SCIM",
                keeper_uid="456",
                before={"name": "Old SCIM"},
            ),
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="id.scim.okta",
                resource_type="identity_scim",
                title="Okta",
                keeper_uid="457",
                after={"prefix": "OKTA-", "unique_groups": True},
            ),
        ],
        ["old.example.com", "id.scim.old", "id.scim.okta"],
    )
    plan.allow_delete = True

    outcomes = provider.apply_identity_plan(plan, dry_run=False)

    assert domain_calls == [
        {
            "params": params,
            "action": "delete",
            "domain": "old.example.com",
            "format": "json",
            "force": True,
        }
    ]
    assert scim_delete_calls == [{"params": params, "target": "456", "force": True}]
    assert scim_edit_calls == [
        {
            "params": params,
            "target": "457",
            "prefix": "OKTA-",
            "unique_groups": "on",
        }
    ]
    assert [outcome.action for outcome in outcomes] == ["update", "delete", "delete"]


def test_commander_apply_identity_live_automator_update(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    edit_calls: list[dict[str, Any]] = []

    class FakeAutomatorEdit:
        def execute(self, params: object, **kwargs: Any) -> None:
            edit_calls.append({"params": params, **kwargs})

    params = types.SimpleNamespace(
        automators=[types.SimpleNamespace(automatorId=888, name="Device automator")]
    )
    automator_module = types.ModuleType("keepercommander.commands.automator")
    automator_module.AutomatorEditCommand = FakeAutomatorEdit
    automator_module.AutomatorMixin = types.SimpleNamespace(
        ensure_loaded=lambda p, reload=False: None
    )
    monkeypatch.setitem(sys.modules, "keepercommander.commands.automator", automator_module)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins.integrations."
        "_ensure_keepercommander_version_for_apply",
        lambda: None,
    )
    provider = _provider(monkeypatch)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    plan = build_plan(
        "acme-identity",
        [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="id.auto.device",
                resource_type="identity_automator",
                title="Device automator",
                keeper_uid="888",
                after={
                    "name": "Device automator",
                    "url": "https://automator.example.test",
                    "skills": ["device"],
                },
            )
        ],
        ["id.auto.device"],
    )

    outcomes = provider.apply_identity_plan(plan, dry_run=False)

    assert edit_calls == [
        {
            "params": params,
            "target": "888",
            "name": "Device automator",
            "url": "https://automator.example.test",
            "skill": ["device"],
        }
    ]
    assert outcomes[0].action == "update"


def test_commander_apply_integration_api_key_delete_dispatches_enterprise_helper(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _provider(monkeypatch)
    calls: list[Change] = []

    def fake_delete(change: Change, *, dry_run: bool) -> Any:
        calls.append(change)
        assert dry_run is False
        return types.SimpleNamespace(action="delete", uid_ref=change.uid_ref)

    monkeypatch.setattr(provider, "_apply_enterprise_api_key_delete", fake_delete)
    plan = build_plan(
        "acme-events",
        [
            Change(
                kind=ChangeKind.DELETE,
                uid_ref="events.api.old",
                resource_type="events_api_key",
                title="Old events API key",
                before={"name": "Old events API key", "expiry_days": 400},
            )
        ],
        ["events.api.old"],
    )
    plan.allow_delete = True

    outcomes = provider.apply_events_plan(plan, dry_run=False)

    assert outcomes[0].action == "delete"
    assert calls[0].resource_type == "enterprise_api_key"
    assert calls[0].before["roles"] == [{"name": "SIEM", "action": "read"}]
    assert calls[0].before["expires"] == "never"


def test_commander_apply_events_and_identity_unknown_create_rows_are_noop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _provider(monkeypatch)
    events_plan = build_plan(
        "acme-events",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="events.metadata",
                resource_type="events_metadata",
                title="metadata",
            )
        ],
        ["events.metadata"],
    )
    identity_plan = build_plan(
        "acme-identity",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="identity.metadata",
                resource_type="identity_metadata",
                title="metadata",
            )
        ],
        ["identity.metadata"],
    )

    events_outcome = provider.apply_events_plan(events_plan, dry_run=True)[0]
    identity_outcome = provider.apply_identity_plan(identity_plan, dry_run=False)[0]

    assert events_outcome.action == "noop"
    assert events_outcome.details == {
        "dry_run": True,
        "reason": "events object is declaration-only",
    }
    assert identity_outcome.action == "noop"
    assert identity_outcome.details == {
        "dry_run": False,
        "reason": "identity object is declaration-only",
    }


def test_commander_apply_events_route_delete_and_scim_create_dry_run_edges(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _provider(monkeypatch)
    plan = build_plan(
        "acme-integrations",
        [
            Change(
                kind=ChangeKind.DELETE,
                uid_ref="route.old",
                resource_type="events_event_route",
                title="Old route",
                before={"name": "Old route"},
            ),
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="id.scim.azure",
                resource_type="identity_scim",
                title="Azure SCIM",
                after={"node_id": 12345, "prefix": "AZ-", "unique_groups": True},
            ),
        ],
        ["route.old", "id.scim.azure"],
    )

    events = provider.apply_events_plan(
        build_plan("acme-events", [plan.changes[0]], ["route.old"]),
        dry_run=True,
    )
    identity = provider.apply_identity_plan(
        build_plan("acme-identity", [plan.changes[1]], ["id.scim.azure"]),
        dry_run=True,
    )

    assert events[0].details == {
        "dry_run": True,
        "would": "audit_alert_delete",
        "kwargs": {"target": "Old route", "force": True},
    }
    assert identity[0].details == {
        "dry_run": True,
        "would": "scim_create",
        "kwargs": {"node": "12345", "prefix": "AZ-", "unique_groups": "on"},
    }


def test_commander_apply_identity_scim_update_without_target_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _provider(monkeypatch)
    plan = build_plan(
        "acme-identity",
        [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="",
                resource_type="identity_scim",
                title="No target",
                before={"name": "No target"},
                after={"prefix": "OKTA-"},
            )
        ],
        [""],
    )

    with pytest.raises(CapabilityError, match="requires scim_id or keeper_uid"):
        provider.apply_identity_plan(plan, dry_run=True)


def test_integration_discovery_normalisation_edge_cases() -> None:
    class ModelDumpSource:
        def model_dump(self, **kwargs: Any) -> dict[str, Any]:
            assert kwargs == {"mode": "python", "exclude_none": True, "by_alias": True}
            return {
                "event_routes": [{"uid_ref": "route.desired", "name": "Route Desired"}],
                "audit_alerts": [{"uid_ref": "alert.desired", "name": "Alert Desired"}],
                "scim": "not-a-list",
            }

    desired = integrations_mixin._manifest_rows(ModelDumpSource())

    assert desired["event_routes"] == [{"uid_ref": "route.desired", "name": "Route Desired"}]
    assert desired["scim"] == []
    assert integrations_mixin._manifest_rows(object())["domains"] == []
    assert integrations_mixin._normalise_command_rows(
        {"rows": {"a": ["id-1", "row-name"]}},
        headers=("id", "name"),
    ) == [{"id": "id-1", "name": "row-name"}]
    assert integrations_mixin._normalise_command_rows(
        {"rows": [["id-3", "list-row"]]},
        headers=("id", "name"),
    ) == [{"id": "id-3", "name": "list-row"}]
    assert integrations_mixin._normalise_command_rows(
        {"fallback": {"name": "Fallback"}},
        headers=("name",),
    ) == [{"name": "Fallback"}]
    assert integrations_mixin._normalise_command_rows(
        [["id-2", None, "active"], "bad-row"],
        headers=("id", "name", "status"),
    ) == [{"id": "id-2", "status": "active"}, {}]
    assert integrations_mixin._normalise_command_rows("   ", headers=("id",)) == []
    assert integrations_mixin._normalise_command_rows("not-json", headers=("id",)) == []
    assert integrations_mixin._normalise_command_rows(42, headers=("id",)) == []

    alert = integrations_mixin._normalise_events_alert_row(
        {
            "name": "Alert Desired",
            "id": 321,
            "alertUid": 901,
            "events": ["login_failed", "", "record_shared"],
            "active": "disabled",
            "status": "paused",
        },
        desired=desired,
    )
    assert alert["uid_ref"] == "alert.desired"
    assert alert["keeper_uid"] == "321"
    assert alert["event_types"] == ["login_failed", "record_shared"]
    assert alert["active"] is False
    assert alert["status"] == "paused"

    assert (
        integrations_mixin._normalise_scim_row(
            {"node_id": 12345},
            desired=[{"uid_ref": "id.scim.node", "node_id": "12345"}],
        )["uid_ref"]
        == "id.scim.node"
    )
    assert (
        integrations_mixin._normalise_scim_row(
            {"prefix": "OKTA-"},
            desired=[{"uid_ref": "id.scim.prefix", "prefix": "OKTA-"}],
        )["uid_ref"]
        == "id.scim.prefix"
    )
    assert integrations_mixin._index_rows(
        ["bad-row", {"name": ""}, {"name": "Good"}],
        key_fields=("name",),
    ) == {"Good": {"name": "Good"}}
    assert integrations_mixin._find_desired_by_name([{"name": "Good"}], "") is None
    assert integrations_mixin._find_desired_by_name([{"name": "Good"}], "Missing") is None
    assert integrations_mixin._event_types_from_readback(None) == []
    assert integrations_mixin._event_types_from_readback(7) == ["7"]
    assert integrations_mixin._roles_from_readback(None) == []
    assert integrations_mixin._roles_from_readback("siem:rw,cspm") == [
        {"name": "CSPM", "action": "read"},
        {"name": "SIEM", "action": "read_write"},
    ]
    assert integrations_mixin._roles_from_readback([{"role_name": ""}]) == []
    assert integrations_mixin._roles_from_readback(5) == [{"name": "5", "action": "read"}]
    assert integrations_mixin._first_present({"a": "", "b": None}, "a", "b") is None
    assert integrations_mixin._string_or_none("") is None
    assert integrations_mixin._boolish(0) is False
    assert integrations_mixin._result_id({"token_id": ""}, "token_id") == ""
    assert integrations_mixin._result_id(object(), "token_id") == ""
    assert integrations_mixin._expiry_days_to_expires(None) == "never"
    assert integrations_mixin._expiry_days_to_expires(1) == "24h"
    assert integrations_mixin._expiry_days_to_expires(7) == "7d"
    assert integrations_mixin._expiry_days_to_expires(30) == "30d"
    assert integrations_mixin._expiry_days_to_expires(365) == "1y"
    assert integrations_mixin._expiry_days_to_expires(366) == "never"


def test_integration_run_command_wraps_runtime_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class BrokenCommand:
        def execute(self, _params: object, **_kwargs: Any) -> None:
            raise RuntimeError("boom")

    module = types.ModuleType("keepercommander.commands.integration_broken")
    module.BrokenCommand = BrokenCommand
    monkeypatch.setitem(sys.modules, "keepercommander.commands.integration_broken", module)
    monkeypatch.setattr(
        integrations_mixin,
        "_ensure_keepercommander_version_for_apply",
        lambda: None,
    )
    provider = _provider(monkeypatch)
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="integration.broken",
        resource_type="identity_scim",
        title="Broken",
    )

    with pytest.raises(CapabilityError, match="fake apply failed: RuntimeError"):
        integrations_mixin._run_command(
            provider,
            module_name="keepercommander.commands.integration_broken",
            command_name="BrokenCommand",
            kwargs={},
            change=change,
            failure_label="fake apply",
            next_action="upgrade",
        )


def test_integration_discover_and_run_command_sanitizes_capability_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _provider(monkeypatch)

    with pytest.raises(CapabilityError, match="Commander discovery command"):
        integrations_mixin._discover_command_rows(
            provider,
            module_name="keepercommander.commands.integration_missing",
            command_name="MissingCommand",
            kwargs={},
            headers=("id",),
        )

    class DiscoverRaisesCapabilityError:
        def execute(self, _params: object, **_kwargs: Any) -> None:
            raise CapabilityError(reason="discover already wrapped")

    discover_module = types.ModuleType("keepercommander.commands.integration_discover_wrapped")
    discover_module.DiscoverCommand = DiscoverRaisesCapabilityError
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.integration_discover_wrapped",
        discover_module,
    )
    with pytest.raises(CapabilityError, match="failed: CapabilityError"):
        integrations_mixin._discover_command_rows(
            provider,
            module_name="keepercommander.commands.integration_discover_wrapped",
            command_name="DiscoverCommand",
            kwargs={},
            headers=("id",),
        )

    class ApplyRaisesCapabilityError:
        def execute(self, _params: object, **_kwargs: Any) -> None:
            raise CapabilityError(reason="apply already wrapped")

    apply_module = types.ModuleType("keepercommander.commands.integration_apply_wrapped")
    apply_module.ApplyCommand = ApplyRaisesCapabilityError
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.integration_apply_wrapped",
        apply_module,
    )
    monkeypatch.setattr(
        integrations_mixin,
        "_ensure_keepercommander_version_for_apply",
        lambda: None,
    )
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="integration.wrapped",
        resource_type="identity_scim",
        title="Wrapped",
    )
    with pytest.raises(CapabilityError, match="failed: CapabilityError"):
        integrations_mixin._run_command(
            provider,
            module_name="keepercommander.commands.integration_apply_wrapped",
            command_name="ApplyCommand",
            kwargs={},
            change=change,
            failure_label="fake apply",
            next_action="upgrade",
        )


@pytest.mark.parametrize(
    "helper,desired,row",
    [
        (
            "_normalise_api_key_row",
            [{"uid_ref": "api.one", "name": "API", "expires": "30d"}],
            {"name": "API", "token_id": "1"},
        ),
        (
            "_normalise_scim_row",
            [{"uid_ref": "scim.one", "node_id": "2", "prefix": "P", "unique_groups": True}],
            {"scim_id": "1", "node_id": "2", "prefix": "P"},
        ),
    ],
)
def test_discovery_does_not_invent_live_settings(
    helper: str, desired: list[dict[str, Any]], row: dict[str, Any]
) -> None:
    result = getattr(integration_helpers, helper)(row, desired=desired)
    assert "expires" not in result
    assert "unique_groups" not in result


@pytest.mark.parametrize(
    "helper,args",
    [
        (
            "_find_desired_by_name",
            ([{"uid_ref": "a", "name": "Same"}, {"uid_ref": "b", "name": "SAME"}], "Same"),
        ),
    ],
)
def test_discovery_rejects_ambiguous_names(helper: str, args: tuple[Any, ...]) -> None:
    with pytest.raises(CapabilityError, match="ambiguous"):
        getattr(integration_helpers, helper)(*args)


def test_discovery_rejects_ambiguous_scim_prefix() -> None:
    with pytest.raises(CapabilityError, match="ambiguous"):
        integration_helpers._find_desired_scim(
            [{"uid_ref": "a", "prefix": "P"}, {"uid_ref": "b", "prefix": "P"}],
            node_id=None,
            prefix="P",
        )


def test_discovery_does_not_match_scim_prefix_on_different_node() -> None:
    assert (
        integration_helpers._find_desired_scim(
            [{"uid_ref": "a", "node_id": "1", "prefix": "P"}], node_id="2", prefix="P"
        )
        is None
    )


def test_discovery_rejects_duplicate_index_keys() -> None:
    with pytest.raises(CapabilityError, match="duplicate"):
        integrations_mixin._index_rows(
            [{"name": "Same", "id": "1"}, {"name": "Same", "id": "2"}], key_fields=("name",)
        )


@pytest.mark.parametrize(
    "helper,row,desired",
    [
        ("_normalise_api_key_row", {"name": "API", "keeper_uid": "1", "token_id": "2"}, []),
        ("_normalise_scim_row", {"keeper_uid": "1", "scim_id": "2"}, []),
        ("_normalise_events_alert_row", {"name": "Alert", "keeper_uid": "1", "id": "2"}, {}),
    ],
)
def test_discovery_rejects_uid_mismatch(helper: str, row: dict[str, Any], desired: Any) -> None:
    with pytest.raises(CapabilityError, match="UID mismatch"):
        getattr(integration_helpers, helper)(row, desired=desired)


@pytest.mark.parametrize(
    "marker",
    [
        None,
        {"manager": "someone-else"},
        encode_marker(uid_ref="other", manifest="acme-events", resource_type="events_event_route"),
    ],
)
def test_events_diff_does_not_adopt_non_owner_or_mismatched_marker(marker: Any) -> None:
    manifest = EventsManifestV1.model_validate(
        {
            "name": "acme-events",
            "event_routes": [
                {"uid_ref": "route.one", "name": "Route", "webhook_url": "https://new.test"}
            ],
        }
    )
    changes = compute_events_diff(
        manifest,
        {
            "event_routes": [
                {
                    "uid_ref": "route.one",
                    "name": "Route",
                    "webhook_url": "https://old.test",
                    "marker": marker,
                }
            ]
        },
    )
    assert [c.kind for c in changes] == [ChangeKind.CONFLICT]


def test_events_diff_rejects_ambiguous_name_even_with_duplicate_keys() -> None:
    manifest = EventsManifestV1.model_validate(
        {
            "name": "acme-events",
            "event_routes": [
                {"uid_ref": "route.one", "name": "Route", "webhook_url": "https://new.test"}
            ],
        }
    )
    changes = compute_events_diff(
        manifest,
        {
            "audit_alerts": [
                {"uid_ref": "other", "name": "Route", "id": "1"},
                {"uid_ref": "other", "name": "Route", "id": "2"},
            ]
        },
    )
    assert changes
    assert all(c.kind is ChangeKind.CONFLICT for c in changes)
    assert any(c.uid_ref == "route.one" for c in changes)


def test_audit_alert_update_keeps_rename_and_targets_uid(monkeypatch: pytest.MonkeyPatch) -> None:
    provider = _provider(monkeypatch)
    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="alert.one",
        resource_type="events_audit_alert",
        title="New",
        keeper_uid="12",
        before={"name": "Old"},
        after={"name": "New"},
    )
    result = provider.apply_events_plan(
        build_plan("acme-events", [change], ["alert.one"]), dry_run=True
    )
    assert result[0].details["kwargs"] == {"target": "12", "name": "New"}


@pytest.mark.parametrize(
    "keeper_uid,before,after",
    [
        ("1", {"scim_id": "2"}, {"prefix": "P"}),
        (None, {}, {"prefix": "P"}),
    ],
)
def test_scim_update_does_not_fallback_or_ignore_uid_mismatch(
    keeper_uid: str | None, before: dict[str, Any], after: dict[str, Any]
) -> None:
    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="logical.ref",
        resource_type="identity_scim",
        title="SCIM",
        keeper_uid=keeper_uid,
        before=before,
        after=after,
    )
    with pytest.raises(CapabilityError):
        integration_helpers._scim_target(change)


@pytest.mark.parametrize("block", ["event_routes", "audit_alerts"])
def test_events_diff_owned_rename_uses_stable_uid(block: str) -> None:
    row = {"uid_ref": "route.one", "name": "New", "webhook_url": "https://new.test"}
    manifest = EventsManifestV1.model_validate({"name": "acme-events", "event_routes": [row]})
    live = {
        **row,
        "name": "Old",
        "keeper_uid": "12",
        "id": "12",
        "marker": encode_marker(
            uid_ref="route.one", manifest="acme-events", resource_type="events_event_route"
        ),
    }
    changes = compute_events_diff(manifest, {block: [live]})
    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.UPDATE
    assert changes[0].keeper_uid == "12"
    assert changes[0].after["name"] == "New"


@pytest.mark.parametrize("resource_type", ["events_event_route", "events_audit_alert"])
def test_alert_update_rejects_planned_uid_mismatch_before_command(
    monkeypatch: pytest.MonkeyPatch, resource_type: str
) -> None:
    provider = _provider(monkeypatch)
    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="alert.one",
        resource_type=resource_type,
        title="New",
        keeper_uid="1",
        before={"id": "2", "name": "Old"},
        after={"name": "New"},
    )
    with pytest.raises(CapabilityError, match="UID mismatch"):
        provider.apply_events_plan(
            build_plan("acme-events", [change], ["alert.one"]), dry_run=False
        )


def test_discovery_preserves_live_marker_not_desired_marker() -> None:
    marker = encode_marker(uid_ref="api.one", manifest="other", resource_type="events_api_key")
    result = integration_helpers._normalise_api_key_row(
        {"name": "API", "token_id": "1", "marker": marker},
        desired=[{"uid_ref": "api.one", "name": "API", "marker": {"manager": "desired"}}],
    )
    assert result["marker"] == marker


def test_audit_alert_update_executes_rename_with_stable_target(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[dict[str, Any]] = []

    class FakeEdit:
        def execute(self, params: Any, **kwargs: Any) -> None:
            assert params == "PARAMS"
            calls.append(kwargs)

    class FakeSettings:
        @staticmethod
        def get_alert_configuration(params: Any, target: str) -> dict[str, Any]:
            assert target == "12"
            return {
                "id": 12,
                "alertUid": 901,
                "name": "Old",
                "marker": encode_marker(
                    uid_ref="alert.one",
                    manifest="acme-events",
                    resource_type="events_audit_alert",
                ),
            }

    module = types.ModuleType("keepercommander.commands.audit_alerts")
    FakeSettings.load_settings = staticmethod(
        lambda params, reload=False: {
            "AuditAlertFilter": [FakeSettings.get_alert_configuration(params, "12")]
        }
    )
    module.AuditAlertEdit = FakeEdit
    module.AuditSettingMixin = FakeSettings
    monkeypatch.setitem(sys.modules, module.__name__, module)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins.integrations."
        "_ensure_keepercommander_version_for_apply",
        lambda: None,
    )
    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="alert.one",
        resource_type="events_audit_alert",
        title="New",
        keeper_uid="12",
        before={"name": "Old"},
        after={"name": "New"},
        manifest_name="acme-events",
    )
    result = _provider(monkeypatch).apply_events_plan(
        build_plan("acme-events", [change], ["alert.one"])
    )
    assert calls == [{"target": "12", "name": "New"}]
    assert result[0].action == "update"


def test_discovery_rejects_casefold_name_collision_with_distinct_ids() -> None:
    with pytest.raises(CapabilityError, match="ambiguous"):
        integration_helpers._index_rows(
            [{"name": "API", "token_id": "1"}, {"name": "api", "token_id": "2"}],
            key_fields=("token_id", "name"),
        )


def test_scim_discovery_preserves_observed_unique_groups() -> None:
    result = integration_helpers._normalise_scim_row(
        {"scim_id": "1", "node_id": "2", "unique_groups": False},
        desired=[{"uid_ref": "scim.one", "node_id": "2", "unique_groups": True}],
    )
    assert result["unique_groups"] is False


def test_events_readback_missing_writable_field_is_not_invented_from_desired() -> None:
    manifest = EventsManifestV1.model_validate(
        {
            "name": "acme-events",
            "event_routes": [
                {"uid_ref": "route.one", "name": "Route", "webhook_url": "https://new.test"}
            ],
        }
    )
    live = {
        "uid_ref": "route.one",
        "name": "Route",
        "id": "12",
        "marker": encode_marker(
            uid_ref="route.one", manifest="acme-events", resource_type="events_event_route"
        ),
    }
    changes = compute_events_diff(manifest, {"audit_alerts": [live]})
    assert changes[0].kind is ChangeKind.UPDATE
    assert changes[0].before["webhook_url"] is None
    assert changes[0].after["webhook_url"] == "https://new.test"


@pytest.mark.parametrize("resource_type", ["events_event_route", "events_audit_alert"])
def test_alert_update_rejects_replacement_uid(
    monkeypatch: pytest.MonkeyPatch, resource_type: str
) -> None:
    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="alert.one",
        resource_type=resource_type,
        title="New",
        keeper_uid="1",
        before={"name": "Old"},
        after={"name": "New", "keeper_uid": "2"},
    )
    with pytest.raises(CapabilityError, match="UID mismatch"):
        _provider(monkeypatch).apply_events_plan(
            build_plan("acme-events", [change], ["alert.one"]), dry_run=True
        )


@pytest.mark.parametrize("resource_type", ["events_event_route", "events_audit_alert"])
def test_alert_rename_requires_physical_uid(
    monkeypatch: pytest.MonkeyPatch, resource_type: str
) -> None:
    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="alert.one",
        resource_type=resource_type,
        title="New",
        before={"name": "Old"},
        after={"name": "New"},
    )
    with pytest.raises(CapabilityError, match="rename requires"):
        _provider(monkeypatch).apply_events_plan(
            build_plan("acme-events", [change], ["alert.one"]), dry_run=True
        )


@pytest.mark.parametrize(
    "readback",
    [
        {"id": 12, "name": "Old"},
        {
            "id": 99,
            "name": "Old",
            "marker": encode_marker(
                uid_ref="alert.one", manifest="acme-events", resource_type="events_audit_alert"
            ),
        },
        {
            "id": 12,
            "name": "Old",
            "marker": encode_marker(
                uid_ref="alert.one", manifest="other", resource_type="events_audit_alert"
            ),
        },
    ],
)
def test_alert_update_revalidates_owner_and_uid_before_write(
    monkeypatch: pytest.MonkeyPatch, readback: dict[str, Any], caplog: pytest.LogCaptureFixture
) -> None:
    calls: list[dict[str, Any]] = []

    class FakeEdit:
        def execute(self, params: Any, **kwargs: Any) -> None:
            calls.append(kwargs)

    class FakeSettings:
        @staticmethod
        def get_alert_configuration(params: Any, target: str) -> dict[str, Any]:
            assert target == "12"
            return readback

    module = types.ModuleType("keepercommander.commands.audit_alerts")
    module.AuditAlertEdit = FakeEdit
    module.AuditSettingMixin = FakeSettings
    monkeypatch.setitem(sys.modules, module.__name__, module)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins.integrations."
        "_ensure_keepercommander_version_for_apply",
        lambda: None,
    )
    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="alert.one",
        resource_type="events_audit_alert",
        title="New",
        keeper_uid="12",
        before={"name": "Old"},
        after={"name": "New"},
        manifest_name="acme-events",
    )
    with (
        caplog.at_level(
            "INFO", logger="keeper_manifest.providers._commander_handlers.integrations"
        ),
        pytest.raises(CapabilityError),
    ):
        _provider(monkeypatch).apply_events_plan(build_plan("acme-events", [change], ["alert.one"]))
    assert calls == []
    assert "integration target verified" not in caplog.text


@pytest.mark.parametrize("resource_type", ["events_event_route", "events_audit_alert"])
@pytest.mark.parametrize(
    ("owner", "logged_owner"),
    [("acme-events", "acme-events"), ("sensitive-auth-sentinel", "<redacted>")],
)
def test_alert_update_logs_only_verified_safe_identity(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    resource_type: str,
    owner: str,
    logged_owner: str,
) -> None:
    alert = {
        "id": 12,
        "name": "private-alert-title-sentinel",
        "password": "private-password-sentinel",  # pragma: allowlist secret
        "recipients": [{"webhook": {"url": "https://private.example/secret-hook"}}],
        "marker": encode_marker(uid_ref="alert.one", manifest=owner, resource_type=resource_type),
    }
    module = types.ModuleType("keepercommander.commands.audit_alerts")
    module.AuditSettingMixin = types.SimpleNamespace(
        get_alert_configuration=lambda params, target: alert
    )
    monkeypatch.setitem(sys.modules, module.__name__, module)
    handler = IntegrationsHandler.__new__(IntegrationsHandler)
    handler._get_keeper_params = lambda: "PARAMS"
    handler._with_keeper_session_refresh = lambda fn: fn()
    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="alert.one",
        resource_type=resource_type,
        title="private-alert-title-sentinel",
        keeper_uid="12",
        manifest_name=owner,
        after={"auth_header": "sensitive-auth-sentinel"},
    )

    with caplog.at_level(
        "INFO", logger="keeper_manifest.providers._commander_handlers.integrations"
    ):
        handler._validate_alert_update(change, "12", dry_run=False)

    assert caplog.messages == [
        f"integration target verified uid=12 type={resource_type} "
        f"owner_manifest={logged_owner!r} owner_verified=true"
    ]
    for secret in (
        "sensitive-auth-sentinel",
        "private-password-sentinel",
        "private-alert-title-sentinel",
        "https://private.example/secret-hook",
    ):
        assert secret not in caplog.text


@pytest.mark.parametrize("resource_type", ["events_event_route", "events_audit_alert"])
def test_alert_create_numeric_name_uses_new_native_id(
    monkeypatch: pytest.MonkeyPatch, resource_type: str
) -> None:
    rows = [{"id": 42, "alertUid": 900, "name": "Existing"}]
    recipients: list[dict[str, Any]] = []

    class Settings:
        @staticmethod
        def load_settings(params: Any, reload: bool = False) -> dict[str, Any]:
            assert reload is True
            return {"AuditAlertFilter": list(rows)}

    class Add:
        def execute(self, params: Any, **kwargs: Any) -> None:
            rows.append({"id": 43, "alertUid": 901, "name": kwargs["name"]})

    class Recipients:
        def execute(self, params: Any, **kwargs: Any) -> None:
            recipients.append(kwargs)

    module = types.ModuleType("keepercommander.commands.audit_alerts")
    module.AuditSettingMixin = Settings
    module.AuditAlertAdd = Add
    module.AuditAlertRecipients = Recipients
    monkeypatch.setitem(sys.modules, module.__name__, module)
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="route.numeric",
        resource_type=resource_type,
        title="42",
        after={
            "name": "42",
            "webhook_url": "https://example.com/hook",
            "notify_emails": ["soc@example.com"],
        },
        manifest_name="acme-events",
    )
    result = _provider(monkeypatch).apply_events_plan(build_plan("acme-events", [change], []))
    assert recipients and all(row["target"] == "43" for row in recipients)
    assert result[0].keeper_uid == "43"


def test_alert_discovery_distinguishes_command_id_from_alert_uid() -> None:
    row = integration_helpers._normalise_events_alert_row(
        {"id": 43, "alertUid": 901, "name": "42"}, desired={}
    )
    assert row["keeper_uid"] == "43"


@pytest.mark.parametrize("fails", [False, True])
@pytest.mark.parametrize("discovery", [False, True])
def test_integration_command_never_emits_sensitive_streams(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    fails: bool,
    discovery: bool,
) -> None:
    secret = "https://private.example/hook/secret-sentinel"  # pragma: allowlist secret

    class Command:
        def execute(self, params: Any, **kwargs: Any) -> Any:
            print(secret)
            print(secret, file=sys.stderr)
            if fails:
                raise RuntimeError(secret)
            return "[]"

    module = types.ModuleType("fake_integration_output")
    module.Command = Command
    monkeypatch.setitem(sys.modules, module.__name__, module)
    provider = _provider(monkeypatch)
    kwargs: dict[str, Any] = dict(module_name=module.__name__, command_name="Command", kwargs={})
    if discovery:

        def invoke() -> Any:
            return integration_helpers._discover_command_rows(provider, **kwargs, headers=())
    else:
        change = Change(
            kind=ChangeKind.CREATE, uid_ref="a", resource_type="events_event_route", title="a"
        )

        def invoke() -> Any:
            return integration_helpers._run_command(
                provider, **kwargs, change=change, failure_label="test", next_action="inspect"
            )

    if fails:
        with pytest.raises(CapabilityError) as exc:
            invoke()
        assert secret not in str(exc.value)
    else:
        invoke()
    captured = capsys.readouterr()
    assert captured.out == captured.err == ""


def test_native_alert_create_readback_without_marker_cannot_converge() -> None:
    manifest = EventsManifestV1.model_validate(
        {
            "name": "acme-events",
            "event_routes": [
                {"uid_ref": "route.one", "name": "Route", "webhook_url": "https://example.com/hook"}
            ],
        }
    )
    changes = compute_events_diff(
        manifest,
        {"audit_alerts": [{"id": 43, "alertUid": 901, "name": "Route", "uid_ref": "route.one"}]},
    )
    assert len(changes) == 1 and changes[0].kind is ChangeKind.CONFLICT
    assert "does not persist manifest markers" in (changes[0].reason or "")


@pytest.mark.parametrize("mode", ["missing", "ambiguous", "alias_only", "reused_id", "read_error"])
def test_alert_create_refuses_unproven_post_create_identity(
    monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    created = False
    calls: list[dict[str, Any]] = []

    class Settings:
        @staticmethod
        def load_settings(params: Any, reload: bool = False) -> dict[str, Any]:
            if not created:
                return {"AuditAlertFilter": [{"id": 42, "name": "Existing"}]}
            if mode == "read_error":
                raise RuntimeError("secret-readback-error")
            rows: list[dict[str, Any]] = []
            if mode == "ambiguous":
                rows = [{"id": 43, "name": "42"}, {"id": 44, "name": "42"}]
            elif mode == "alias_only":
                rows = [{"alertUid": 43, "name": "42"}]
            elif mode == "reused_id":
                rows = [{"id": 42, "name": "42"}]
            return {"AuditAlertFilter": rows}

    class Add:
        def execute(self, params: Any, **kwargs: Any) -> None:
            nonlocal created
            created = True

    class Recipients:
        def execute(self, params: Any, **kwargs: Any) -> None:
            calls.append(kwargs)

    module = types.ModuleType("keepercommander.commands.audit_alerts")
    module.AuditSettingMixin = Settings
    module.AuditAlertAdd = Add
    module.AuditAlertRecipients = Recipients
    monkeypatch.setitem(sys.modules, module.__name__, module)
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="route.one",
        resource_type="events_event_route",
        title="42",
        after={"name": "42"},
    )
    with pytest.raises(CapabilityError) as exc:
        _provider(monkeypatch).apply_events_plan(build_plan("acme-events", [change], []))
    assert created and not calls
    assert "secret-readback-error" not in str(exc.value)


def test_real_sdk_numeric_alert_name_does_not_capture_existing_alert(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import copy

    sdk = pytest.importorskip("keepercommander.commands.audit_alerts")
    rows = [{"id": 42, "alertUid": 900, "name": "Existing", "filter": {}}]
    requests: list[dict[str, Any]] = []

    def load_settings(params: Any, reload: bool = False) -> dict[str, Any]:
        return {"AuditAlertFilter": copy.deepcopy(rows)}

    def communicate(params: Any, request: dict[str, Any]) -> dict[str, Any]:
        requests.append(copy.deepcopy(request))
        assert request["command"] == "put_enterprise_setting"
        assert request["type"] == "AuditAlertFilter"
        row = copy.deepcopy(request["settings"])
        rows[:] = [existing for existing in rows if existing["id"] != row["id"]] + [row]
        return {}

    monkeypatch.setattr(sdk.AuditSettingMixin, "load_settings", staticmethod(load_settings))
    monkeypatch.setattr(sdk.AuditSettingMixin, "SETTINGS", None)
    monkeypatch.setattr(sdk.api, "communicate", communicate)
    # Fix only randomness, retaining real Add/Recipients/View and numeric lookup.
    monkeypatch.setattr(sdk.secrets, "randbelow", lambda n: 901)
    provider = _provider(monkeypatch)
    params = types.SimpleNamespace(enterprise={})
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="route.one",
        resource_type="events_event_route",
        title="42",
        after={"name": "42", "webhook_url": "https://example.com/secret-hook"},
    )
    outcomes = provider.apply_events_plan(build_plan("acme-events", [change], []))
    assert outcomes[0].keeper_uid == "43"
    assert [request["settings"]["id"] for request in requests] == [43, 43]
    assert "recipients" not in rows[0]
    assert rows[1]["recipients"][0]["webhook"]["url"] == "https://example.com/secret-hook"
    assert "marker" not in rows[1]
    captured = capsys.readouterr()
    assert captured.out == captured.err == ""


@pytest.mark.parametrize("kind", [ChangeKind.UPDATE, ChangeKind.DELETE])
def test_numeric_alert_name_without_planned_id_cannot_authorize_update(
    monkeypatch: pytest.MonkeyPatch,
    kind: ChangeKind,
) -> None:
    calls: list[dict[str, Any]] = []
    module = types.ModuleType("keepercommander.commands.audit_alerts")
    module.AuditSettingMixin = types.SimpleNamespace(
        get_alert_configuration=lambda params, target: {
            "id": 42,
            "name": "Different alert",
            "marker": encode_marker(
                uid_ref="route.one", manifest="acme-events", resource_type="events_event_route"
            ),
        }
    )

    class Edit:
        def execute(self, params: Any, **kwargs: Any) -> None:
            calls.append(kwargs)

    module.AuditAlertEdit = Edit
    module.AuditAlertDelete = Edit
    monkeypatch.setitem(sys.modules, module.__name__, module)
    change = Change(
        kind=kind,
        uid_ref="route.one",
        resource_type="events_event_route",
        title="42",
        before={"name": "42"},
        after={"frequency": "5:minute"},
        manifest_name="acme-events",
    )
    with pytest.raises(CapabilityError, match="physical UID"):
        _provider(monkeypatch).apply_events_plan(build_plan("acme-events", [change], []))
    assert not calls
