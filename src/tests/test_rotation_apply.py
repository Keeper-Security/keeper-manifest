"""Tests for rotation apply methods."""

from __future__ import annotations

import sys

import pytest

from keeper_manifest.core import CapabilityError, Change, ChangeKind, Plan
from keeper_manifest.providers._commander_mixins import rotation as rotation_mixin
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def _plan(*changes: Change) -> Plan:
    return Plan("rotation-apply", list(changes), [c.uid_ref or "" for c in changes])


def _change(kind: ChangeKind = ChangeKind.UPDATE, *, reason: str | None = None) -> Change:
    return Change(
        kind=kind,
        uid_ref="rotation.1",
        resource_type="rotation_policy",
        title="Rotation One",
        keeper_uid="REC_UID",
        after={"record_uid_ref": "REC_UID", "schedule_type": "ON_DEMAND"},
        reason=reason,
    )


def _provider(monkeypatch: pytest.MonkeyPatch) -> CommanderCliProvider:
    monkeypatch.setattr(rotation_mixin, "_ensure_keepercommander_version_for_apply", lambda: None)
    return CommanderCliProvider.__new__(CommanderCliProvider)


def test_apply_rotation_dry_run_returns_dry_run_outcomes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outcomes = _provider(monkeypatch).apply_rotation_plan(_plan(_change()), dry_run=True)

    assert outcomes
    assert all(outcome.details.get("dry_run") is True for outcome in outcomes)


def test_apply_rotation_empty_plan_returns_empty_list(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _provider(monkeypatch).apply_rotation_plan(_plan()) == []


def test_apply_rotation_import_error_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _provider(monkeypatch)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.discoveryrotation", None)

    with pytest.raises(CapabilityError):
        provider.apply_rotation_plan(_plan(_change()))


def test_apply_rotation_conflict_is_detected(monkeypatch: pytest.MonkeyPatch) -> None:
    outcomes = _provider(monkeypatch).apply_rotation_plan(
        _plan(_change(ChangeKind.CONFLICT, reason="blocked"))
    )

    assert outcomes[0].action == "conflict"
    assert outcomes[0].details == {"reason": "blocked"}


def test_apply_rotation_noop_when_live_matches_desired(monkeypatch: pytest.MonkeyPatch) -> None:
    outcomes = _provider(monkeypatch).apply_rotation_plan(_plan(_change(ChangeKind.NOOP)))

    assert outcomes[0].action == "noop"
