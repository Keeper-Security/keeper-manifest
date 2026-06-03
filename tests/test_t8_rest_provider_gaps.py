"""REST provider coverage for SIEM and integration family apply paths."""

from __future__ import annotations

from typing import Any

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.models_integrations_events import EVENTS_FAMILY, EventsManifestV1
from keeper_manifest.core.models_integrations_identity import (
    IDENTITY_FAMILY,
    IdentityManifestV1,
)
from keeper_manifest.core.models_siem import SIEM_FAMILY, SiemManifestV1
from keeper_manifest.core.planner import build_plan
from keeper_manifest.providers.integrations_events_provider import IntegrationsEventsProvider
from keeper_manifest.providers.integrations_identity_provider import IntegrationsIdentityProvider
from keeper_manifest.providers.siem_provider import SiemProvider


class _CaptureEventsProvider(IntegrationsEventsProvider):
    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def _rest_post(self, endpoint: str, payload: dict[str, Any]) -> dict[str, Any]:
        self.calls.append((endpoint, payload))
        if payload["method"] == "GET":
            return {"configuration": {"event_routes": [], "audit_alerts": [], "api_keys": []}}
        return {"ok": True}


class _CaptureIdentityProvider(IntegrationsIdentityProvider):
    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def _rest_post(self, endpoint: str, payload: dict[str, Any]) -> dict[str, Any]:
        self.calls.append((endpoint, payload))
        if payload["method"] == "GET":
            return {
                "configuration": {
                    "domains": [],
                    "scim": [],
                    "sso_providers": [],
                    "outbound_email": None,
                }
            }
        return {"ok": True}


class _CaptureSiemProvider(SiemProvider):
    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def _rest_post(self, endpoint: str, payload: dict[str, Any]) -> dict[str, Any]:
        self.calls.append((endpoint, payload))
        if payload["method"] == "GET":
            return {"configuration": {"alerts": []}}
        return {"ok": True}


def test_events_rest_provider_dry_run_falls_back_when_endpoint_unknown() -> None:
    provider = IntegrationsEventsProvider()
    manifest = EventsManifestV1.model_validate(
        {
            "schema": EVENTS_FAMILY,
            "name": "events",
            "event_routes": [
                {
                    "uid_ref": "route.splunk",
                    "name": "Splunk",
                    "webhook_url": "https://splunk.example.test/hook",
                }
            ],
        }
    )

    outcomes = provider.apply(manifest, dry_run=True)

    assert [outcome.action for outcome in outcomes] == ["create"]
    assert outcomes[0].details == {"dry_run": True, "family": EVENTS_FAMILY}


def test_events_rest_provider_posts_desired_configuration() -> None:
    provider = _CaptureEventsProvider(endpoint_base="/keeper/events")
    manifest = EventsManifestV1.model_validate(
        {
            "schema": EVENTS_FAMILY,
            "name": "events",
            "event_routes": [
                {
                    "uid_ref": "route.splunk",
                    "name": "Splunk",
                    "event_types": ["login_failed"],
                    "webhook_url": "https://splunk.example.test/hook",
                }
            ],
        }
    )

    outcomes = provider.apply(manifest, dry_run=False)

    assert [endpoint for endpoint, _payload in provider.calls] == ["keeper/events", "keeper/events"]
    assert provider.calls[0][1] == {"method": "GET", "family": EVENTS_FAMILY}
    assert provider.calls[1][1]["method"] == "PUT"
    assert provider.calls[1][1]["configuration"]["event_routes"][0]["uid_ref"] == "route.splunk"
    assert outcomes[0].details == {
        "dry_run": False,
        "family": EVENTS_FAMILY,
        "endpoint": "keeper/events",
    }


def test_identity_rest_provider_dry_run_empty_manifest_uses_zero_rest_calls() -> None:
    provider = _CaptureIdentityProvider(endpoint_base="/keeper/identity")
    manifest = IdentityManifestV1.model_validate({"schema": IDENTITY_FAMILY})

    outcomes = provider.apply(manifest, dry_run=True)

    assert outcomes == []
    assert provider.calls == []


def test_identity_rest_provider_posts_singleton_outbound_email() -> None:
    provider = _CaptureIdentityProvider(endpoint_base="/keeper/identity")
    manifest = IdentityManifestV1.model_validate(
        {
            "schema": IDENTITY_FAMILY,
            "domains": [{"name": "acme.example.com", "verified": True}],
            "outbound_email": {
                "from_address": "noreply@acme.example.com",
                "reply_to": "soc@acme.example.com",
            },
        }
    )

    outcomes = provider.apply(manifest, dry_run=False)

    assert [endpoint for endpoint, _payload in provider.calls] == [
        "keeper/identity",
        "keeper/identity",
    ]
    posted = provider.calls[1][1]["configuration"]
    assert posted["domains"][0]["name"] == "acme.example.com"
    assert posted["outbound_email"]["from_address"] == "noreply@acme.example.com"
    assert [outcome.action for outcome in outcomes] == ["create", "create"]


def test_siem_rest_provider_posts_alert_configuration() -> None:
    provider = _CaptureSiemProvider(endpoint_base="/keeper/siem")
    manifest = SiemManifestV1.model_validate(
        {
            "schema": SIEM_FAMILY,
            "name": "siem",
            "alerts": [
                {
                    "uid_ref": "alert.failed-logins",
                    "name": "Failed Logins",
                    "frequency": "5:minute",
                    "audit_events": ["login_failed"],
                    "recipients": [
                        {"type": "webhook", "endpoint": "https://siem.example.test/hook"}
                    ],
                }
            ],
        }
    )

    outcomes = provider.apply(manifest, dry_run=False)

    assert [endpoint for endpoint, _payload in provider.calls] == ["keeper/siem", "keeper/siem"]
    assert provider.calls[0][1] == {"method": "GET", "family": SIEM_FAMILY}
    posted = provider.calls[1][1]
    assert posted["method"] == "PUT"
    assert posted["configuration"]["alerts"][0]["name"] == "Failed Logins"
    assert outcomes[0].details == {
        "dry_run": False,
        "family": SIEM_FAMILY,
        "endpoint": "keeper/siem",
    }


def test_siem_apply_plan_without_endpoint_raises_on_mutation() -> None:
    provider = SiemProvider()
    plan = build_plan(
        "siem",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="alert.no-endpoint",
                resource_type="siem_alert",
                title="No endpoint",
                after={"name": "No endpoint"},
            )
        ],
        ["alert.no-endpoint"],
    )

    with pytest.raises(CapabilityError, match="keeper-siem.v1 write endpoint is not confirmed"):
        provider.apply_siem_plan(plan, dry_run=False)
