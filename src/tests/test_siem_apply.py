"""Tests for keeper-siem.v1 Commander audit-alert wiring.

All tests are fully offline: no network, no live Commander session.
Commander command classes are replaced by simple callables that record
their invocations.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.metadata import encode_marker
from keeper_manifest.core.models_siem import (
    SIEM_FAMILY,
    SiemAlertRule,
    SiemManifestV1,
    SiemRecipient,
    load_siem_manifest,
)
from keeper_manifest.core.planner import Plan, build_plan
from keeper_manifest.core.siem_diff import compute_siem_diff
from keeper_manifest.providers._commander_handlers.siem import SiemHandler
from keeper_manifest.providers.mock import MockProvider

# ---------------------------------------------------------------------------
# Model validation
# ---------------------------------------------------------------------------


def test_siem_alert_rule_roundtrip() -> None:
    """SiemAlertRule parses a full payload and serialises back cleanly."""
    rule = SiemAlertRule(
        uid_ref="alert.login-failures",
        name="login-failures",
        frequency="5:minute",
        audit_events=["login_failed"],
        active=True,
        recipients=[
            SiemRecipient(type="email", endpoint="sec@example.com"),
            SiemRecipient(
                type="webhook",
                endpoint="https://siem.example.com/hook",
                cert_errors="ignore",
                generate_token=True,
            ),
        ],
    )
    d = rule.model_dump(mode="python", by_alias=True)
    assert d["uid_ref"] == "alert.login-failures"
    assert d["name"] == "login-failures"
    assert d["frequency"] == "5:minute"
    assert d["recipients"][0]["type"] == "email"
    assert d["recipients"][1]["cert_errors"] == "ignore"
    assert d["recipients"][1]["generate_token"] is True


def test_siem_manifest_with_alerts() -> None:
    """SiemManifestV1 accepts audit-alert rules."""
    m = SiemManifestV1(
        **{
            "schema": SIEM_FAMILY,
            "name": "test-siem",
            "alerts": [
                {
                    "uid_ref": "alert.all-events",
                    "name": "all-events-webhook",
                    "frequency": "1:event",
                    "audit_events": [],
                    "active": True,
                    "recipients": [{"type": "webhook", "endpoint": "https://splunk.internal/hec"}],
                }
            ],
        }
    )
    assert len(m.alerts) == 1
    assert m.alerts[0].name == "all-events-webhook"


def test_siem_manifest_catalogues_sinks_routes_and_alerts() -> None:
    """SIEM manifests keep declaration-only sink/route rows in the UID catalogue."""
    m = SiemManifestV1(
        **{
            "schema": SIEM_FAMILY,
            "name": "test-siem",
            "sinks": [
                {
                    "uid_ref": "sink.splunk",
                    "name": "Splunk HEC",
                    "type": "splunk",
                    "endpoint": "https://splunk.example.test/hec",
                }
            ],
            "routes": [
                {
                    "uid_ref": "route.auth",
                    "event_type_patterns": ["login_*"],
                    "sink_uid_refs": ["sink.splunk"],
                }
            ],
            "alerts": [{"uid_ref": "alert.auth", "name": "Auth Alert"}],
        }
    )

    assert m.iter_uid_refs() == [
        ("sink.splunk", "siem_sink"),
        ("route.auth", "siem_route"),
        ("alert.auth", "siem_alert"),
    ]


def test_siem_manifest_route_unknown_sink_rejected() -> None:
    """Routes cannot point at undeclared sinks."""
    with pytest.raises(Exception, match="unknown sink_uid_refs"):
        SiemManifestV1(
            **{
                "schema": SIEM_FAMILY,
                "name": "test-siem",
                "routes": [
                    {
                        "uid_ref": "route.auth",
                        "event_type_patterns": ["login_*"],
                        "sink_uid_refs": ["sink.missing"],
                    }
                ],
            }
        )


def test_siem_manifest_duplicate_alert_names_rejected() -> None:
    """Duplicate alert names raise a validation error."""
    with pytest.raises(Exception, match="duplicate"):
        SiemManifestV1(
            **{
                "schema": SIEM_FAMILY,
                "name": "test-siem",
                "alerts": [
                    {"uid_ref": "alert.1", "name": "duplicate"},
                    {"uid_ref": "alert.2", "name": "duplicate"},
                ],
            }
        )


def test_load_siem_manifest_alerts() -> None:
    """load_siem_manifest validates and parses the alerts section."""
    doc = {
        "schema": "keeper-siem.v1",
        "name": "test-siem",
        "alerts": [
            {
                "uid_ref": "alert.admin-changes",
                "name": "admin-changes",
                "frequency": "1:hour",
                "audit_events": ["enterprise_setting_change"],
                "active": True,
                "recipients": [{"type": "email", "endpoint": "admin@example.com"}],
            }
        ],
    }
    manifest = load_siem_manifest(doc)
    assert isinstance(manifest, SiemManifestV1)
    assert manifest.alerts[0].name == "admin-changes"
    assert manifest.alerts[0].recipients[0].endpoint == "admin@example.com"


# ---------------------------------------------------------------------------
# Diff engine - alerts block
# ---------------------------------------------------------------------------


def _alert_manifest(*alert_dicts: dict[str, Any]) -> SiemManifestV1:
    alerts = []
    for alert in alert_dicts:
        row = dict(alert)
        row.setdefault("uid_ref", str(row.get("name", "alert")))
        alerts.append(row)
    return SiemManifestV1(**{"schema": SIEM_FAMILY, "name": "test-siem", "alerts": alerts})


def test_siem_diff_new_alert_is_create() -> None:
    """A new alert in the desired manifest and absent from live → CREATE."""
    desired = _alert_manifest({"name": "new-alert", "frequency": "1:event"})
    changes = compute_siem_diff(desired, live_siem=None)
    creates = [c for c in changes if c.kind is ChangeKind.CREATE]
    assert len(creates) == 1
    assert creates[0].uid_ref == "new-alert"
    assert creates[0].resource_type == "siem_alert"


def test_siem_diff_catalogue_sinks_routes_and_alerts() -> None:
    """Sinks/routes plan as declaration-only catalogue rows; alerts remain live-applied."""
    desired = SiemManifestV1(
        **{
            "schema": SIEM_FAMILY,
            "name": "test-siem",
            "sinks": [
                {
                    "uid_ref": "sink.splunk",
                    "name": "Splunk HEC",
                    "type": "splunk",
                    "endpoint": "https://splunk.example.test/hec",
                }
            ],
            "routes": [
                {
                    "uid_ref": "route.auth",
                    "event_type_patterns": ["login_*"],
                    "sink_uid_refs": ["sink.splunk"],
                }
            ],
            "alerts": [{"uid_ref": "alert.auth", "name": "Auth Alert"}],
        }
    )

    changes = compute_siem_diff(desired, live_siem=None)
    by_uid = {change.uid_ref: change for change in changes}

    assert by_uid["sink.splunk"].kind is ChangeKind.CREATE
    assert by_uid["sink.splunk"].resource_type == "siem_sink"
    assert by_uid["route.auth"].kind is ChangeKind.CREATE
    assert by_uid["route.auth"].resource_type == "siem_route"
    assert by_uid["alert.auth"].kind is ChangeKind.CREATE
    assert by_uid["alert.auth"].resource_type == "siem_alert"


def test_siem_diff_unchanged_alert_is_noop() -> None:
    """Same alert in desired and live → NOOP."""
    payload = {"name": "stable", "frequency": "1:event", "active": True, "audit_events": []}
    desired = _alert_manifest(payload)
    live = _alert_manifest(payload)
    changes = compute_siem_diff(desired, live_siem=live)
    noops = [c for c in changes if c.kind is ChangeKind.NOOP and c.uid_ref == "stable"]
    assert len(noops) == 1


def test_siem_diff_changed_frequency_is_update() -> None:
    """Frequency change on an existing alert → UPDATE."""
    desired = _alert_manifest({"name": "freq-change", "frequency": "1:hour"})
    live = _alert_manifest({"name": "freq-change", "frequency": "1:event"})
    changes = compute_siem_diff(desired, live_siem=live)
    updates = [c for c in changes if c.kind is ChangeKind.UPDATE]
    assert len(updates) == 1
    assert updates[0].uid_ref == "freq-change"


def test_siem_diff_alert_matches_by_uid_ref_not_name() -> None:
    """Alert rename keeps identity via uid_ref and plans UPDATE, not create/skip."""
    desired = _alert_manifest({"uid_ref": "alert.rename", "name": "New Name"})
    live = _alert_manifest({"uid_ref": "alert.rename", "name": "Old Name"})
    changes = compute_siem_diff(desired, live_siem=live)
    updates = [c for c in changes if c.kind is ChangeKind.UPDATE]
    assert len(updates) == 1
    assert updates[0].uid_ref == "alert.rename"
    assert updates[0].after["name"] == "New Name"


def test_siem_diff_live_only_alert_is_skip_by_default() -> None:
    """Alert present in live but absent from desired → SKIP (not DELETE) by default."""
    desired = _alert_manifest()
    live = _alert_manifest({"name": "orphan-alert"})
    changes = compute_siem_diff(desired, live_siem=live)
    skips = [c for c in changes if c.kind is ChangeKind.SKIP]
    assert len(skips) == 1
    assert skips[0].uid_ref == "orphan-alert"


def test_siem_diff_allow_delete_produces_delete() -> None:
    """allow_delete=True emits DELETE only for owned live alerts and SKIP for unmarked ones."""
    desired = _alert_manifest()
    unmarked_changes = compute_siem_diff(
        desired, live_siem=_alert_manifest({"name": "old-alert"}), allow_delete=True
    )
    assert [c.kind for c in unmarked_changes] == [ChangeKind.SKIP]

    live = {
        "alerts": [
            {
                "uid_ref": "old-alert",
                "name": "old-alert",
                "marker": encode_marker(
                    uid_ref="old-alert",
                    manifest="test-siem",
                    resource_type="siem_alert",
                ),
            }
        ]
    }
    changes = compute_siem_diff(desired, live_siem=live, allow_delete=True)
    deletes = [c for c in changes if c.kind is ChangeKind.DELETE]
    assert len(deletes) == 1


# ---------------------------------------------------------------------------
# Mock provider apply_siem_plan
# ---------------------------------------------------------------------------


def _make_siem_plan(manifest: SiemManifestV1, live: SiemManifestV1 | None = None) -> Plan:
    changes = compute_siem_diff(manifest, live_siem=live, manifest_name=SIEM_FAMILY)
    order = [alert.uid_ref for alert in manifest.alerts]
    return build_plan(SIEM_FAMILY, changes, order)


def test_mock_apply_siem_create() -> None:
    """Mock provider records a create outcome for a new alert rule."""
    provider = MockProvider()
    manifest = _alert_manifest(
        {
            "name": "login-alert",
            "frequency": "1:event",
            "audit_events": ["login_failed"],
            "active": True,
            "recipients": [{"type": "email", "endpoint": "sec@example.com"}],
        }
    )
    plan = _make_siem_plan(manifest)
    outcomes = provider.apply_siem_plan(plan, dry_run=False)
    creates = [o for o in outcomes if o.action == "created"]
    assert len(creates) == 1
    assert creates[0].uid_ref == "login-alert"


def test_mock_apply_siem_delete() -> None:
    """Mock provider records a delete outcome when allow_delete=True and alert is owned."""
    provider = MockProvider()
    desired = _alert_manifest()
    live = {
        "alerts": [
            {
                "uid_ref": "old-alert",
                "name": "old-alert",
                "marker": encode_marker(
                    uid_ref="old-alert",
                    manifest="test-siem",
                    resource_type="siem_alert",
                ),
            }
        ]
    }
    changes = compute_siem_diff(desired, live_siem=live, allow_delete=True)
    plan = build_plan(SIEM_FAMILY, changes, [])
    outcomes = provider.apply_siem_plan(plan)
    deletes = [o for o in outcomes if o.action == "deleted"]
    assert len(deletes) == 1
    assert deletes[0].uid_ref == "old-alert"


def test_mock_apply_siem_dry_run() -> None:
    """dry_run=True still returns create outcomes without mutation."""
    provider = MockProvider()
    manifest = _alert_manifest({"name": "dry-run-alert"})
    plan = _make_siem_plan(manifest)
    outcomes = provider.apply_siem_plan(plan, dry_run=True)
    creates = [o for o in outcomes if o.action == "created"]
    assert len(creates) == 1
    assert creates[0].details.get("mock") is True


def test_mock_apply_siem_sinks_routes_are_declaration_only() -> None:
    """Mock apply surfaces sinks/routes as explicit noops instead of provider errors."""
    provider = MockProvider()
    manifest = SiemManifestV1(
        **{
            "schema": SIEM_FAMILY,
            "name": "test-siem",
            "sinks": [
                {
                    "uid_ref": "sink.splunk",
                    "name": "Splunk HEC",
                    "type": "splunk",
                    "endpoint": "https://splunk.example.test/hec",
                }
            ],
            "routes": [
                {
                    "uid_ref": "route.auth",
                    "event_type_patterns": ["login_*"],
                    "sink_uid_refs": ["sink.splunk"],
                }
            ],
            "alerts": [{"uid_ref": "alert.auth", "name": "Auth Alert"}],
        }
    )
    plan = _make_siem_plan(manifest)

    outcomes = provider.apply_siem_plan(plan, dry_run=False)

    by_uid = {outcome.uid_ref: outcome for outcome in outcomes}
    assert by_uid["sink.splunk"].action == "noop"
    assert by_uid["sink.splunk"].details["reason"].startswith("offline-declaration only")
    assert by_uid["route.auth"].action == "noop"
    assert by_uid["alert.auth"].action == "created"


# ---------------------------------------------------------------------------
# Commander apply_siem_plan (patched)
# ---------------------------------------------------------------------------


def _make_patched_provider() -> Any:
    """Return a _SiemMixin instance with patched transport methods."""
    from keeper_manifest.providers._commander_mixins.siem import _SiemMixin

    class _FakeProvider(_SiemMixin):
        def _get_keeper_params(self) -> Any:
            return MagicMock()

        def _with_keeper_session_refresh(self, fn: Any, *args: Any, **kwargs: Any) -> Any:
            _ = args, kwargs
            return fn

    return _FakeProvider()


def test_commander_apply_siem_dry_run_create() -> None:
    """Dry-run returns would_apply outcomes without touching Commander."""
    provider = _make_patched_provider()
    manifest = _alert_manifest(
        {
            "name": "dry-webhook",
            "frequency": "1:event",
            "audit_events": ["vault_record_view"],
            "recipients": [{"type": "webhook", "endpoint": "https://siem.example.com/hook"}],
        }
    )
    plan = _make_siem_plan(manifest)

    outcomes = provider.apply_siem_plan(plan, dry_run=True)

    would_apply = [o for o in outcomes if o.action == "dry-run"]
    assert len(would_apply) == 1
    assert would_apply[0].details["would"] == "create"
    assert would_apply[0].details["name"] == "dry-webhook"


def test_siem_handler_dry_run_create() -> None:
    manifest = _alert_manifest({"name": "handler-dry-run"})
    plan = _make_siem_plan(manifest)
    params = SimpleNamespace(enterprise={})
    handler = SiemHandler(get_keeper_params=lambda: params)

    with patch("importlib.import_module", return_value=MagicMock()):
        outcomes = handler.apply_siem_plan(plan, dry_run=True)

    assert outcomes[0].action == "dry-run"
    assert outcomes[0].details == {"would": "create", "name": "handler-dry-run"}


def test_commander_apply_siem_import_error_raises_capability_error() -> None:
    """Missing Commander audit-alert module reports a capability error."""
    provider = _make_patched_provider()
    plan = _make_siem_plan(_alert_manifest({"name": "missing-module"}))

    with patch("importlib.import_module", side_effect=ImportError("no audit_alerts")):
        with pytest.raises(CapabilityError, match="audit_alerts module unavailable"):
            provider.apply_siem_plan(plan, dry_run=False)


def test_commander_apply_siem_conflict_row_returns_conflict() -> None:
    """Conflict rows are surfaced as outcomes instead of Commander calls."""
    from keeper_manifest.core.diff import Change

    provider = _make_patched_provider()
    plan = Plan(
        manifest_name=SIEM_FAMILY,
        changes=[
            Change(
                kind=ChangeKind.CONFLICT,
                uid_ref="alert.blocked",
                resource_type="siem_alert",
                title="blocked",
                reason="duplicate alert",
            )
        ],
        order=[],
    )

    with patch("importlib.import_module", return_value=MagicMock()):
        outcomes = provider.apply_siem_plan(plan, dry_run=False)

    assert len(outcomes) == 1
    assert outcomes[0].action == "conflict"
    assert outcomes[0].details["reason"] == "duplicate alert"


def test_commander_apply_siem_live_create_calls_audit_alert_add() -> None:
    """Live apply calls AuditAlertAdd and AuditAlertRecipients for a CREATE change."""
    provider = _make_patched_provider()
    manifest = _alert_manifest(
        {
            "uid_ref": "alert.live-alert",
            "name": "live-alert",
            "frequency": "5:minute",
            "audit_events": ["login_failed"],
            "active": True,
            "recipients": [
                {
                    "type": "webhook",
                    "endpoint": "https://siem.example.com/hook",
                    "cert_errors": "enforce",
                }
            ],
        }
    )
    plan = _make_siem_plan(manifest)

    add_calls: list[dict[str, Any]] = []
    recipient_calls: list[dict[str, Any]] = []

    class _FakeAuditAlertList:
        def execute(self, params: Any, **kwargs: Any) -> str:
            return "[]"

    class _FakeAuditAlertAdd:
        def execute(self, params: Any, **kwargs: Any) -> None:
            add_calls.append(dict(kwargs))

    class _FakeAuditAlertRecipients:
        def execute(self, params: Any, **kwargs: Any) -> None:
            recipient_calls.append(dict(kwargs))

    fake_mod = MagicMock(
        AuditAlertList=_FakeAuditAlertList,
        AuditAlertAdd=_FakeAuditAlertAdd,
        AuditAlertRecipients=_FakeAuditAlertRecipients,
    )
    with patch("importlib.import_module", return_value=fake_mod):
        outcomes = provider.apply_siem_plan(plan, dry_run=False)

    assert len(add_calls) == 1
    assert add_calls[0]["name"] == "live-alert"
    assert add_calls[0]["frequency"] == "5:minute"
    assert add_calls[0]["audit_event"] == ["login_failed"]
    assert add_calls[0]["active"] == "on"
    assert len(recipient_calls) == 1
    assert recipient_calls[0]["target"] == "live-alert"
    assert recipient_calls[0]["webhook"] == "https://siem.example.com/hook"
    assert recipient_calls[0]["cert_errors"] == "enforce"
    assert "generate_token" not in recipient_calls[0]

    creates = [o for o in outcomes if o.action == "created"]
    assert len(creates) == 1
    assert creates[0].keeper_uid == "live-alert"


def test_commander_apply_siem_loads_enterprise_before_audit_alert_add() -> None:
    """Commander audit-alert commands need enterprise settings warmed first."""
    provider = _make_patched_provider()
    params = SimpleNamespace(enterprise=None)
    provider._get_keeper_params = lambda: params
    manifest = _alert_manifest({"uid_ref": "alert.live", "name": "live-alert"})
    plan = _make_siem_plan(manifest)
    query_calls: list[Any] = []

    class _FakeApi:
        @staticmethod
        def query_enterprise(query_params: Any) -> None:
            query_calls.append(query_params)
            query_params.enterprise = {"users": []}

    class _FakeAuditAlertList:
        def execute(self, params: Any, **kwargs: Any) -> str:
            return "[]"

    class _FakeAuditAlertAdd:
        def execute(self, params: Any, **kwargs: Any) -> None:
            assert params.enterprise is not None

    fake_mod = MagicMock(
        AuditAlertList=_FakeAuditAlertList,
        AuditAlertAdd=_FakeAuditAlertAdd,
        AuditAlertRecipients=MagicMock(),
    )

    def _fake_import_module(name: str) -> Any:
        if name == "keepercommander.commands.audit_alerts":
            return fake_mod
        if name == "keepercommander.api":
            return _FakeApi
        raise ImportError(name)

    with patch(
        "keeper_manifest.providers._commander_mixins.siem.importlib.import_module",
        side_effect=_fake_import_module,
    ):
        outcomes = provider.apply_siem_plan(plan, dry_run=False)

    assert query_calls == [params]
    assert outcomes[0].action == "created"


def test_commander_apply_siem_recipient_failure_returns_outcome() -> None:
    """Recipient command failures are per-recipient outcomes, not whole-apply failures."""
    provider = _make_patched_provider()
    manifest = _alert_manifest(
        {
            "uid_ref": "alert.recipient",
            "name": "recipient-alert",
            "recipients": [{"type": "email", "endpoint": "soc@example.com"}],
        }
    )
    plan = _make_siem_plan(manifest)

    class _FakeAuditAlertList:
        def execute(self, params: Any, **kwargs: Any) -> str:
            return "[]"

    class _FakeAuditAlertAdd:
        def execute(self, params: Any, **kwargs: Any) -> None:
            return None

    class _FakeAuditAlertRecipients:
        def execute(self, params: Any, **kwargs: Any) -> None:
            raise RuntimeError("recipient rejected")

    fake_mod = MagicMock(
        AuditAlertList=_FakeAuditAlertList,
        AuditAlertAdd=_FakeAuditAlertAdd,
        AuditAlertRecipients=_FakeAuditAlertRecipients,
    )
    with patch("importlib.import_module", return_value=fake_mod):
        outcomes = provider.apply_siem_plan(plan, dry_run=False)

    assert [o.action for o in outcomes] == ["created", "recipient-failed"]
    assert outcomes[1].uid_ref == "alert.recipient:recipient:soc@example.com"
    assert "recipient rejected" in outcomes[1].details["error"]


def test_commander_apply_siem_update_uses_existing_alert_uid() -> None:
    """Live update finds an existing alert by name and edits by alertUid."""
    provider = _make_patched_provider()
    desired = _alert_manifest(
        {"uid_ref": "alert.existing", "name": "existing-alert", "frequency": "5:minute"}
    )
    live = _alert_manifest(
        {"uid_ref": "alert.existing", "name": "existing-alert", "frequency": "1:event"}
    )
    plan = _make_siem_plan(desired, live=live)

    edit_calls: list[dict[str, Any]] = []

    class _FakeAuditAlertList:
        def execute(self, params: Any, **kwargs: Any) -> str:
            return '[{"name": "existing-alert", "alertUid": 12345}]'

    class _FakeAuditAlertEdit:
        def execute(self, params: Any, **kwargs: Any) -> None:
            edit_calls.append(dict(kwargs))

    fake_mod = MagicMock(AuditAlertList=_FakeAuditAlertList, AuditAlertEdit=_FakeAuditAlertEdit)
    with patch("importlib.import_module", return_value=fake_mod):
        outcomes = provider.apply_siem_plan(plan, dry_run=False)

    assert len(edit_calls) == 1
    assert edit_calls[0]["target"] == "12345"
    assert edit_calls[0]["frequency"] == "5:minute"
    updates = [o for o in outcomes if o.action == "updated"]
    assert len(updates) == 1
    assert updates[0].keeper_uid == "12345"


def test_commander_apply_siem_delete_failure_raises_capability_error() -> None:
    """Delete command failures are wrapped with SIEM context."""
    from keeper_manifest.core.diff import Change

    provider = _make_patched_provider()
    plan = Plan(
        manifest_name=SIEM_FAMILY,
        changes=[
            Change(
                kind=ChangeKind.DELETE,
                uid_ref="alert.delete",
                resource_type="siem_alert",
                title="delete-alert",
                before={"name": "delete-alert"},
            )
        ],
        order=["alert.delete"],
    )

    class _FakeAuditAlertDelete:
        def execute(self, params: Any, **kwargs: Any) -> None:
            raise RuntimeError("delete rejected")

    fake_mod = MagicMock(AuditAlertDelete=_FakeAuditAlertDelete)
    with patch("importlib.import_module", return_value=fake_mod):
        with pytest.raises(CapabilityError, match="audit-alert delete failed"):
            provider.apply_siem_plan(plan, dry_run=False)


def test_commander_discover_siem_alerts_maps_names_to_manifest_uid_refs() -> None:
    """Discovery returns manifest-shaped rows keyed by alert name."""
    provider = _make_patched_provider()
    manifest = _alert_manifest(
        {
            "uid_ref": "alert.failed",
            "name": "Failed Login Alert",
            "frequency": "5:minute",
            "audit_events": ["login_failed"],
            "recipients": [{"type": "email", "endpoint": "soc@example.com"}],
        }
    )

    class _FakeAuditSettingMixin:
        EVENT_TYPES = [(1, "login_failed")]

        @staticmethod
        def load_settings(params: Any, reload: bool = False) -> dict[str, Any]:
            _ = params, reload
            return {
                "AuditAlertFilter": [
                    {
                        "id": 7,
                        "name": "Failed Login Alert",
                        "frequency": {"period": "minutes", "count": 5},
                        "filter": {"events": [1]},
                        "recipients": [{"id": 1, "email": "soc@example.com"}],
                    }
                ],
                "AuditAlertContext": [{"id": 7, "disabled": False}],
            }

    fake_mod = MagicMock(AuditSettingMixin=_FakeAuditSettingMixin)
    with patch("importlib.import_module", return_value=fake_mod):
        live = provider.discover_siem_alerts(manifest)

    row = live["Failed Login Alert"]
    assert row["uid_ref"] == "alert.failed"
    assert row["keeper_uid"] == "7"
    assert row["frequency"] == "5:minute"
    assert row["audit_events"] == ["login_failed"]
    assert row["recipients"] == [{"type": "email", "endpoint": "soc@example.com"}]


def test_commander_discover_siem_alerts_without_settings_mixin_uses_json_list() -> None:
    """Discovery falls back to AuditAlertList JSON and preserves manifest uid_ref mapping."""
    provider = _make_patched_provider()

    class _FakeAuditAlertList:
        def execute(self, params: Any, **kwargs: Any) -> str:
            return '{"alerts": [{"name": "Webhook Alert", "id": 42}]}'

    fake_mod = MagicMock(AuditAlertList=_FakeAuditAlertList, AuditSettingMixin=None)
    manifest_source = {"alerts": [{"uid_ref": "alert.webhook", "name": "Webhook Alert"}]}

    with patch("importlib.import_module", return_value=fake_mod):
        live = provider.discover_siem_alerts(manifest_source)

    row = live["Webhook Alert"]
    assert row["uid_ref"] == "alert.webhook"
    assert row["keeper_uid"] == "42"


def test_commander_discover_siem_alerts_normalises_phone_and_webhook_recipients() -> None:
    """Settings discovery maps phone and webhook recipient shapes to manifest rows."""
    provider = _make_patched_provider()

    class _FakeAuditSettingMixin:
        EVENT_TYPES = [(2, "record_add"), (1, "login_failed")]

        @staticmethod
        def load_settings(params: Any, reload: bool = False) -> dict[str, Any]:
            _ = params, reload
            return {
                "AuditAlertFilter": [
                    {
                        "id": 8,
                        "name": "Webhook Alert",
                        "frequency": {"period": "hours", "count": 2},
                        "filter": {"events": [2, 1, 999]},
                        "recipients": [
                            {"phoneCountry": 44, "phone": "7000000000"},
                            {
                                "webhook": {
                                    "url": "https://siem.example/hook",
                                    "allowUnverifiedCertificate": True,
                                    "template": '{"event": "${event}"}',
                                }
                            },
                        ],
                    }
                ],
                "AuditAlertContext": [{"id": 8, "disabled": True}],
            }

    fake_mod = MagicMock(AuditSettingMixin=_FakeAuditSettingMixin)
    with patch("importlib.import_module", return_value=fake_mod):
        live = provider.discover_siem_alerts({})

    row = live["Webhook Alert"]
    assert row["frequency"] == "2:hours"
    assert row["audit_events"] == ["login_failed", "record_add"]
    assert row["active"] is False
    assert row["recipients"] == [
        {"type": "phone", "endpoint": "+447000000000"},
        {
            "type": "webhook",
            "endpoint": "https://siem.example/hook",
            "cert_errors": "ignore",
            "http_body": '{"event": "${event}"}',
        },
    ]


def test_commander_apply_siem_skips_non_siem_rows() -> None:
    from keeper_manifest.core.diff import Change

    provider = _make_patched_provider()
    plan = Plan(
        manifest_name=SIEM_FAMILY,
        changes=[
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="not.siem",
                resource_type="not_siem_alert",
                title="Ignored",
                after={"name": "Ignored"},
            )
        ],
        order=[],
    )

    with patch("importlib.import_module", return_value=MagicMock()):
        assert provider.apply_siem_plan(plan, dry_run=False) == []


def test_commander_apply_siem_wraps_alert_apply_failures() -> None:
    provider = _make_patched_provider()
    plan = _make_siem_plan(_alert_manifest({"uid_ref": "alert.fail", "name": "fail-alert"}))

    class _BrokenAuditAlertList:
        def execute(self, params: Any, **kwargs: Any) -> str:
            raise RuntimeError(f"list rejected: {params!r} {kwargs!r}")

    fake_mod = MagicMock(AuditAlertList=_BrokenAuditAlertList)
    with patch("importlib.import_module", return_value=fake_mod):
        with pytest.raises(CapabilityError, match="audit-alert apply failed"):
            provider.apply_siem_plan(plan, dry_run=False)


def test_commander_apply_siem_recipient_kwargs_for_body_token_and_phone() -> None:
    provider = _make_patched_provider()
    manifest = _alert_manifest(
        {
            "uid_ref": "alert.recipients",
            "name": "recipient-alert",
            "recipients": [
                {
                    "type": "webhook",
                    "endpoint": "https://siem.example.com/hook",
                    "http_body": '{"event":"${event}"}',
                    "generate_token": True,
                },
                {"type": "phone", "endpoint": "+15550101010"},
            ],
        }
    )
    plan = _make_siem_plan(manifest)
    recipient_calls: list[dict[str, Any]] = []

    class _FakeAuditAlertList:
        def execute(self, params: Any, **kwargs: Any) -> str:
            return "[]"

    class _FakeAuditAlertAdd:
        def execute(self, params: Any, **kwargs: Any) -> None:
            return None

    class _FakeAuditAlertRecipients:
        def execute(self, params: Any, **kwargs: Any) -> None:
            recipient_calls.append(dict(kwargs))

    fake_mod = MagicMock(
        AuditAlertList=_FakeAuditAlertList,
        AuditAlertAdd=_FakeAuditAlertAdd,
        AuditAlertRecipients=_FakeAuditAlertRecipients,
    )
    with patch("importlib.import_module", return_value=fake_mod):
        outcomes = provider.apply_siem_plan(plan, dry_run=False)

    recipient_calls = sorted(recipient_calls, key=lambda row: sorted(row)[-1])
    assert recipient_calls == [
        {
            "target": "recipient-alert",
            "action": "add",
            "phone": "+15550101010",
        },
        {
            "target": "recipient-alert",
            "action": "add",
            "webhook": "https://siem.example.com/hook",
            "http_body": '{"event":"${event}"}',
            "cert_errors": "enforce",
            "generate_token": True,
        },
    ]
    assert [outcome.action for outcome in outcomes] == [
        "created",
        "recipient-added",
        "recipient-added",
    ]


def test_commander_discover_siem_alerts_import_error_raises_capability_error() -> None:
    provider = _make_patched_provider()

    with patch("importlib.import_module", side_effect=ImportError("no audit alerts")):
        with pytest.raises(CapabilityError, match="Commander SIEM discovery is unavailable"):
            provider.discover_siem_alerts({})


def test_commander_apply_siem_delete_success_and_capability_passthrough() -> None:
    """DELETE returns a deleted outcome; pre-wrapped capability errors are not masked."""
    from keeper_manifest.core.diff import Change

    provider = _make_patched_provider()
    delete_plan = Plan(
        manifest_name=SIEM_FAMILY,
        changes=[
            Change(
                kind=ChangeKind.DELETE,
                uid_ref="alert.old",
                resource_type="siem_alert",
                title="Old alert",
                keeper_uid="alert-uid-1",
                before={"name": "Old alert"},
            )
        ],
        order=["alert.old"],
    )
    delete_calls: list[dict[str, Any]] = []

    class _FakeAuditAlertDelete:
        def execute(self, params: Any, **kwargs: Any) -> None:
            delete_calls.append(dict(kwargs))

    fake_delete_mod = MagicMock(AuditAlertDelete=_FakeAuditAlertDelete)
    with patch("importlib.import_module", return_value=fake_delete_mod):
        outcomes = provider.apply_siem_plan(delete_plan, dry_run=False)

    assert delete_calls == [{"target": "alert-uid-1", "force": True}]
    assert outcomes[0].action == "deleted"
    assert outcomes[0].keeper_uid == "alert-uid-1"

    create_plan = _make_siem_plan(_alert_manifest({"uid_ref": "alert.fail", "name": "fail"}))

    class _CapabilityAuditAlertList:
        def execute(self, params: Any, **kwargs: Any) -> str:
            raise CapabilityError(reason="already wrapped")

    fake_capability_mod = MagicMock(AuditAlertList=_CapabilityAuditAlertList)
    with patch("importlib.import_module", return_value=fake_capability_mod):
        with pytest.raises(CapabilityError, match="already wrapped"):
            provider.apply_siem_plan(create_plan, dry_run=False)


def test_commander_apply_siem_update_sends_all_editable_fields() -> None:
    """UPDATE maps name, event, and active changes into AuditAlertEdit kwargs."""
    from keeper_manifest.core.diff import Change

    provider = _make_patched_provider()
    plan = Plan(
        manifest_name=SIEM_FAMILY,
        changes=[
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="alert.renamed",
                resource_type="siem_alert",
                title="New alert",
                before={"name": "Old alert"},
                after={
                    "name": "New alert",
                    "audit_events": ["login_failed", "record_add"],
                    "active": False,
                },
            )
        ],
        order=["alert.renamed"],
    )
    edit_calls: list[dict[str, Any]] = []

    class _FakeAuditAlertList:
        def execute(self, params: Any, **kwargs: Any) -> str:
            return '[{"name": "Old alert", "id": "alert-uid-2"}]'

    class _FakeAuditAlertEdit:
        def execute(self, params: Any, **kwargs: Any) -> None:
            edit_calls.append(dict(kwargs))

    fake_mod = MagicMock(AuditAlertList=_FakeAuditAlertList, AuditAlertEdit=_FakeAuditAlertEdit)
    with patch("importlib.import_module", return_value=fake_mod):
        outcomes = provider.apply_siem_plan(plan, dry_run=False)

    assert edit_calls == [
        {
            "target": "alert-uid-2",
            "name": "New alert",
            "audit_event": ["login_failed", "record_add"],
            "active": "off",
        }
    ]
    assert outcomes[0].action == "updated"


def test_commander_discover_siem_alerts_wraps_generic_failure() -> None:
    provider = _make_patched_provider()

    class _BrokenAuditSettingMixin:
        EVENT_TYPES: list[tuple[int, str]] = []

        @staticmethod
        def load_settings(params: Any, reload: bool = False) -> dict[str, Any]:
            _ = params, reload
            raise RuntimeError("settings rejected")

    fake_mod = MagicMock(AuditSettingMixin=_BrokenAuditSettingMixin)
    with patch("importlib.import_module", return_value=fake_mod):
        with pytest.raises(CapabilityError, match="Commander SIEM discovery failed"):
            provider.discover_siem_alerts({})


def test_commander_discover_siem_alerts_empty_bad_and_fallback_shapes() -> None:
    """Discovery tolerates malformed Commander readback without false live rows."""
    provider = _make_patched_provider()

    class _BadSettingsMixin:
        EVENT_TYPES: list[tuple[int, str]] = []

        @staticmethod
        def load_settings(params: Any, reload: bool = False) -> dict[str, Any]:
            _ = params, reload
            return {"AuditAlertFilter": "not-a-list"}

    with patch(
        "importlib.import_module", return_value=MagicMock(AuditSettingMixin=_BadSettingsMixin)
    ):
        assert provider.discover_siem_alerts(object()) == {}

    class _NonListAuditAlertList:
        def execute(self, params: Any, **kwargs: Any) -> str:
            _ = params, kwargs
            return '"not-a-list"'

    fake_fallback = MagicMock(AuditSettingMixin=None, AuditAlertList=_NonListAuditAlertList)
    with patch("importlib.import_module", return_value=fake_fallback):
        assert provider.discover_siem_alerts({"alerts": [42]}) == {}


def test_commander_discover_siem_alerts_normalises_bad_frequency_filter_and_recipients() -> None:
    provider = _make_patched_provider()

    class _MixedAuditSettingMixin:
        EVENT_TYPES = [(1, "login_failed")]

        @staticmethod
        def load_settings(params: Any, reload: bool = False) -> dict[str, Any]:
            _ = params, reload
            return {
                "AuditAlertFilter": [
                    {
                        "id": 1,
                        "name": "Bad Shapes",
                        "frequency": "not-a-mapping",
                        "filter": "not-a-mapping",
                        "recipients": "not-a-list",
                    },
                    {
                        "id": 2,
                        "name": "Bad Recipient",
                        "frequency": {"period": "minutes", "count": 0},
                        "filter": {"events": [1]},
                        "recipients": ["not-a-mapping"],
                    },
                ],
                "AuditAlertContext": [],
            }

    fake_mod = MagicMock(AuditSettingMixin=_MixedAuditSettingMixin)
    manifest_source = {"alerts": ["not-a-row", {"uid_ref": "alert.bad", "name": "Bad Shapes"}]}
    with patch("importlib.import_module", return_value=fake_mod):
        live = provider.discover_siem_alerts(manifest_source)

    assert live["Bad Shapes"]["uid_ref"] == "alert.bad"
    assert live["Bad Shapes"]["frequency"] == "1:event"
    assert live["Bad Shapes"]["audit_events"] == []
    assert live["Bad Shapes"]["recipients"] == []
    assert live["Bad Recipient"]["frequency"] == "1:minute"
    assert live["Bad Recipient"]["audit_events"] == ["login_failed"]
    assert live["Bad Recipient"]["recipients"] == []


# ---------------------------------------------------------------------------
# Commander apply_siem_plan - webhook sinks (quick win: sinks via audit-alert)
# ---------------------------------------------------------------------------


def _sink_manifest(*sinks: dict[str, Any]) -> SiemManifestV1:
    return SiemManifestV1(**{"schema": SIEM_FAMILY, "name": "test-siem", "sinks": list(sinks)})


def _plan_from_manifest(manifest: SiemManifestV1) -> Plan:
    changes = compute_siem_diff(manifest, live_siem=None, manifest_name=SIEM_FAMILY)
    order = [uid_ref for uid_ref, _ in manifest.iter_uid_refs()]
    return build_plan(SIEM_FAMILY, changes, order)


def test_commander_apply_siem_webhook_sink_calls_audit_alert_add() -> None:
    """A webhook siem_sink applies via AuditAlertAdd + AuditAlertRecipients."""
    provider = _make_patched_provider()
    manifest = _sink_manifest(
        {
            "uid_ref": "sink.webhook",
            "name": "edge-webhook-sink",
            "type": "webhook",
            "endpoint": "https://siem.example.com/hec",
            "filter": {"event_types": ["login_failed", "vault_record_view"]},
        }
    )
    plan = _plan_from_manifest(manifest)

    add_calls: list[dict[str, Any]] = []
    recipient_calls: list[dict[str, Any]] = []

    class _FakeAuditAlertList:
        def execute(self, params: Any, **kwargs: Any) -> str:
            return "[]"

    class _FakeAuditAlertAdd:
        def execute(self, params: Any, **kwargs: Any) -> None:
            add_calls.append(dict(kwargs))

    class _FakeAuditAlertRecipients:
        def execute(self, params: Any, **kwargs: Any) -> None:
            recipient_calls.append(dict(kwargs))

    fake_mod = MagicMock(
        AuditAlertList=_FakeAuditAlertList,
        AuditAlertAdd=_FakeAuditAlertAdd,
        AuditAlertRecipients=_FakeAuditAlertRecipients,
    )
    with patch("importlib.import_module", return_value=fake_mod):
        outcomes = provider.apply_siem_plan(plan, dry_run=False)

    assert len(add_calls) == 1
    assert add_calls[0]["name"] == "edge-webhook-sink"
    assert add_calls[0]["audit_event"] == ["login_failed", "vault_record_view"]
    assert len(recipient_calls) == 1
    assert recipient_calls[0]["webhook"] == "https://siem.example.com/hec"
    assert any(o.action == "created" for o in outcomes)


def test_commander_apply_siem_non_webhook_sink_is_declaration_only() -> None:
    """A splunk siem_sink has no Commander push verb → declaration-only noop."""
    provider = _make_patched_provider()
    manifest = _sink_manifest(
        {
            "uid_ref": "sink.splunk",
            "name": "splunk-sink",
            "type": "splunk",
            "endpoint": "https://splunk.internal/hec",
        }
    )
    plan = _plan_from_manifest(manifest)

    with patch("importlib.import_module", return_value=MagicMock()):
        outcomes = provider.apply_siem_plan(plan, dry_run=False)

    assert len(outcomes) == 1
    assert outcomes[0].action == "noop"
    assert "no Commander push verb" in outcomes[0].details["reason"]


def test_commander_apply_siem_webhook_sink_dry_run() -> None:
    """Dry-run on a webhook sink reports a would-create without Commander calls."""
    provider = _make_patched_provider()
    manifest = _sink_manifest(
        {
            "uid_ref": "sink.webhook",
            "name": "dry-sink",
            "type": "webhook",
            "endpoint": "https://siem.example.com/hook",
        }
    )
    plan = _plan_from_manifest(manifest)

    with patch("importlib.import_module", return_value=MagicMock()):
        outcomes = provider.apply_siem_plan(plan, dry_run=True)

    would = [o for o in outcomes if o.action == "dry-run"]
    assert len(would) == 1
    assert would[0].details["name"] == "dry-sink"
