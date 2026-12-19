"""Offline security regressions for explicit SIEM native-ID intent."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from pydantic import ValidationError

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.models_siem import SiemManifestV1, load_siem_manifest
from keeper_manifest.core.siem_diff import compute_siem_diff
from keeper_manifest.providers._commander_handlers.siem import SiemHandler


def _manifest(*, pin: Any = None, block: str = "alerts", name: str = "Wanted") -> SiemManifestV1:
    row: dict[str, Any] = {"uid_ref": "alert.reviewed", "name": name}
    if pin is not None:
        row["native_alert_id"] = pin
    if block == "sinks":
        row.update(type="webhook", endpoint="https://example.test/hook")
    else:
        row["frequency"] = "2:minute"
    return SiemManifestV1.model_validate({"schema": "keeper-siem.v1", "name": "test", block: [row]})


@pytest.mark.parametrize("block", ["alerts", "sinks"])
def test_name_only_live_match_never_authorises_siem_update(block: str) -> None:
    desired = _manifest(block=block)
    observed = {
        "alerts": [
            {
                "uid_ref": "alert.reviewed",
                "keeper_uid": "99",
                "name": "Wanted",
                "frequency": "1:event",
            }
        ]
    }

    changes = compute_siem_diff(desired, observed)

    assert not any(
        c.kind in (ChangeKind.UPDATE, ChangeKind.DELETE, ChangeKind.CREATE) for c in changes
    )
    assert any(
        c.kind is ChangeKind.CONFLICT and "native_alert_id" in (c.reason or "") for c in changes
    )


def test_discovery_does_not_assign_desired_uid_ref_by_name() -> None:
    mod = MagicMock(AuditSettingMixin=None)
    mod.AuditAlertList.return_value.execute.return_value = [{"id": 99, "name": "Wanted"}]
    handler = SiemHandler(get_keeper_params=lambda: SimpleNamespace(enterprise={}))
    with patch("importlib.import_module", return_value=mod):
        observed = handler.discover_siem_alerts(_manifest())

    assert observed["Wanted"]["uid_ref"] != "alert.reviewed"
    assert not any(c.kind is ChangeKind.UPDATE for c in compute_siem_diff(_manifest(), observed))


@pytest.mark.parametrize("block", ["alerts", "sinks"])
def test_schema_and_model_accept_explicit_positive_native_id(block: str) -> None:
    manifest = _manifest(pin=42, block=block)
    loaded = load_siem_manifest(manifest.model_dump(by_alias=True, exclude_none=True))
    assert getattr(loaded, block)[0].native_alert_id == 42


@pytest.mark.parametrize("pin", [True, 0, -1, "42", 42.5])
def test_native_id_pin_rejects_non_positive_or_non_integer_intent(pin: Any) -> None:
    with pytest.raises(ValidationError):
        _manifest(pin=pin)


@pytest.mark.parametrize("block", ["alerts", "sinks"])
def test_explicit_pin_matches_native_id_not_name_or_uid_ref(block: str) -> None:
    changes = compute_siem_diff(
        _manifest(pin=42, block=block, name="Renamed"),
        {
            "alerts": [
                {"keeper_uid": "99", "uid_ref": "alert.reviewed", "name": "Wrong"},
                {"keeper_uid": "42", "uid_ref": "unmanaged", "name": "Old"},
            ]
        },
    )
    update = next(c for c in changes if c.kind is ChangeKind.UPDATE)
    assert update.keeper_uid == "42"
    assert update.after["native_alert_id"] == 42
    assert update.after["name"] == "Renamed"


def test_missing_pinned_id_never_adopts_same_name_or_creates_replacement() -> None:
    changes = compute_siem_diff(
        _manifest(pin=42), {"alerts": [{"keeper_uid": "99", "name": "Wanted"}]}
    )
    assert not any(c.kind in (ChangeKind.UPDATE, ChangeKind.CREATE) for c in changes)
    assert any(c.kind is ChangeKind.CONFLICT for c in changes)


@pytest.mark.parametrize("kind", [ChangeKind.UPDATE, ChangeKind.DELETE])
@pytest.mark.parametrize("payload", [{}, {"native_alert_id": True}, {"native_alert_id": 99}])
def test_planned_uid_without_matching_explicit_pin_cannot_write(
    kind: ChangeKind,
    payload: dict[str, Any],
) -> None:
    change = Change(
        kind=kind,
        uid_ref="alert.reviewed",
        resource_type="siem_alert",
        title="Wanted",
        keeper_uid="42",
        before={"name": "Wanted"},
        after=payload,
    )
    mod = MagicMock()
    mod.AuditAlertList.return_value.execute.return_value = [{"id": 42, "name": "Wanted"}]
    handler = SiemHandler(get_keeper_params=lambda: SimpleNamespace(enterprise={}))
    with pytest.raises(CapabilityError, match="native_alert_id"):
        if kind is ChangeKind.DELETE:
            handler.delete_siem_alert(mod, object(), change)
        else:
            handler.apply_siem_alert(mod, object(), change)
    mod.AuditAlertEdit.assert_not_called()
    mod.AuditAlertDelete.assert_not_called()
    mod.AuditAlertRecipients.assert_not_called()


def test_observed_marker_or_native_id_is_not_manifest_delete_authority() -> None:
    from keeper_manifest.core.metadata import encode_marker

    observed = {
        "alerts": [
            {
                "uid_ref": "alert.reviewed",
                "keeper_uid": "42",
                "native_alert_id": 42,
                "name": "Wanted",
                "marker": encode_marker(
                    uid_ref="alert.reviewed", manifest="test", resource_type="siem_alert"
                ),
            }
        ]
    }
    changes = compute_siem_diff(
        SiemManifestV1.model_validate({"name": "test"}), observed, allow_delete=True
    )
    assert all(c.kind is ChangeKind.SKIP for c in changes)


def test_manifest_cannot_pin_two_native_resources_to_the_same_id() -> None:
    with pytest.raises(ValidationError, match="duplicate.*native_alert_id"):
        SiemManifestV1.model_validate(
            {
                "name": "test",
                "alerts": [{"uid_ref": "a", "name": "A", "native_alert_id": 42}],
                "sinks": [
                    {
                        "uid_ref": "b",
                        "name": "B",
                        "native_alert_id": 42,
                        "type": "webhook",
                        "endpoint": "https://example.test/hook",
                    }
                ],
            }
        )


@pytest.mark.parametrize("block", ["alerts", "sinks"])
def test_unpinned_identical_live_resource_is_conflict_not_noop(block: str) -> None:
    manifest = _manifest(block=block)
    observed = manifest.model_dump(by_alias=True, exclude_none=True)
    observed[block][0]["id"] = 42
    changes = compute_siem_diff(manifest, observed)
    assert [change.kind for change in changes] == [ChangeKind.CONFLICT]


@pytest.mark.parametrize("block", ["alerts", "sinks"])
def test_pinned_identical_live_resource_is_stable_noop(block: str) -> None:
    manifest = _manifest(pin=42, block=block)
    observed = manifest.model_dump(by_alias=True, exclude_none=True)
    observed[block][0].pop("native_alert_id")
    observed[block][0]["id"] = 42
    changes = compute_siem_diff(manifest, observed)
    assert [change.kind for change in changes] == [ChangeKind.NOOP]
    assert changes[0].after["native_alert_id"] == 42


@pytest.mark.parametrize("source", ["settings", "list"])
@pytest.mark.parametrize("block", ["alerts", "sinks"])
def test_discovery_correlates_explicit_pin_despite_name_change(source: str, block: str) -> None:
    rows = [{"id": 42, "name": "Renamed live"}, {"id": 99, "name": "Wanted"}]
    settings = SimpleNamespace(
        load_settings=MagicMock(return_value={"AuditAlertFilter": rows}), EVENT_TYPES=[]
    )
    mod = MagicMock(AuditSettingMixin=settings if source == "settings" else None)
    mod.AuditAlertList.return_value.execute.return_value = rows
    handler = SiemHandler(get_keeper_params=lambda: SimpleNamespace(enterprise={}))
    with patch("importlib.import_module", return_value=mod):
        observed = handler.discover_siem_alerts(_manifest(pin=42, block=block))
    assert observed["Renamed live"]["uid_ref"] == "alert.reviewed"
    assert observed["Wanted"]["uid_ref"] != "alert.reviewed"
    assert all("native_alert_id" not in row for row in observed.values())


@pytest.mark.parametrize("block", ["alerts", "sinks"])
def test_explicit_pin_survives_delta_plan_and_apply(block: str) -> None:
    from keeper_manifest.core.planner import build_plan

    desired = _manifest(pin=42, block=block, name="Renamed")
    observed = desired.model_dump(by_alias=True, exclude_none=True)
    observed[block][0].update(name="Old", id=42)
    observed[block][0].pop("native_alert_id")
    changes = compute_siem_diff(desired, observed)
    assert len(changes) == 1 and changes[0].kind is ChangeKind.UPDATE
    assert changes[0].after["native_alert_id"] == 42
    plan = build_plan("test", changes, ["alert.reviewed"])
    mod = MagicMock()
    mod.AuditAlertList.return_value.execute.return_value = [{"id": 42, "name": "Old"}]
    handler = SiemHandler(get_keeper_params=lambda: SimpleNamespace(enterprise={}))
    with patch("importlib.import_module", return_value=mod):
        outcomes = handler.apply_siem_plan(plan)
    assert outcomes[0].action == "updated"
    assert mod.AuditAlertEdit.return_value.execute.call_args.kwargs == {
        "target": "42",
        "name": "Renamed",
    }


@pytest.mark.parametrize("kind", [ChangeKind.UPDATE, ChangeKind.DELETE])
@pytest.mark.parametrize("pin", [None, True, 99])
def test_webhook_sink_cannot_launder_observed_uid_into_desired_pin(
    kind: ChangeKind,
    pin: Any,
) -> None:
    from keeper_manifest.core.planner import build_plan

    change = Change(
        kind=kind,
        uid_ref="sink.reviewed",
        resource_type="siem_sink",
        title="Wanted",
        keeper_uid="42",
        before={"type": "webhook", "name": "Wanted"},
        after={"type": "webhook", "native_alert_id": pin},
    )
    mod = MagicMock()
    handler = SiemHandler(get_keeper_params=lambda: SimpleNamespace(enterprise={}))
    with patch("importlib.import_module", return_value=mod):
        with pytest.raises(CapabilityError, match="native_alert_id"):
            handler.apply_siem_plan(build_plan("test", [change], ["sink.reviewed"]))
    mod.AuditAlertEdit.assert_not_called()
    mod.AuditAlertDelete.assert_not_called()


def test_valid_explicit_pin_allows_only_exact_native_delete_target() -> None:
    change = Change(
        kind=ChangeKind.DELETE,
        uid_ref="alert.reviewed",
        resource_type="siem_alert",
        title="Wanted",
        keeper_uid="42",
        after={"native_alert_id": 42},
    )
    mod = MagicMock()
    mod.AuditAlertList.return_value.execute.return_value = [
        {"id": 99, "name": "Wanted"},
        {"id": 42, "name": "Renamed"},
    ]
    handler = SiemHandler(get_keeper_params=lambda: SimpleNamespace(enterprise={}))
    assert handler.delete_siem_alert(mod, object(), change).keeper_uid == "42"
    assert mod.AuditAlertDelete.return_value.execute.call_args.kwargs == {
        "target": "42",
        "force": True,
    }


def test_create_cannot_carry_existing_native_pin() -> None:
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="alert.reviewed",
        resource_type="siem_alert",
        title="Wanted",
        after={"native_alert_id": 42},
    )
    mod = MagicMock()
    handler = SiemHandler(get_keeper_params=lambda: SimpleNamespace(enterprise={}))
    with pytest.raises(CapabilityError, match="native_alert_id"):
        handler.apply_siem_alert(mod, object(), change)
    mod.AuditAlertAdd.assert_not_called()


def test_non_webhook_sink_cannot_declare_native_alert_pin() -> None:
    document = {
        "schema": "keeper-siem.v1",
        "name": "test",
        "sinks": [
            {
                "uid_ref": "sink.test",
                "name": "Test",
                "type": "splunk",
                "endpoint": "https://example.test/hook",
                "native_alert_id": 42,
            }
        ],
    }
    from keeper_manifest.core.errors import SchemaError

    with pytest.raises(ValidationError, match="native_alert_id"):
        SiemManifestV1.model_validate(document)
    with pytest.raises(SchemaError):
        load_siem_manifest(document)
