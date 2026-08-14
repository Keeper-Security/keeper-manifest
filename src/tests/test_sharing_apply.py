"""Tests for sharing apply methods."""

from __future__ import annotations

import sys

import pytest

from keeper_manifest.core import CapabilityError, Change, ChangeKind, Plan
from keeper_manifest.providers._commander_mixins import sharing as sharing_mixin
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def _plan(*changes: Change) -> Plan:
    return Plan("sharing-apply", list(changes), [c.uid_ref or "" for c in changes])


def _change(
    kind: ChangeKind = ChangeKind.CREATE,
    *,
    uid_ref: str = "folder.1",
    resource_type: str = "sharing_folder",
    after: dict[str, object] | None = None,
    reason: str | None = None,
) -> Change:
    return Change(
        kind=kind,
        uid_ref=uid_ref,
        resource_type=resource_type,
        title=uid_ref,
        after=after if after is not None else {"path": "Projects"},
        reason=reason,
    )


def _provider(monkeypatch: pytest.MonkeyPatch) -> CommanderCliProvider:
    monkeypatch.setattr(sharing_mixin, "_ensure_keepercommander_version_for_apply", lambda: None)
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    setattr(provider, "_folder_uid", "folder-uid")
    return provider


def test_apply_sharing_dry_run_returns_dry_run_outcomes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outcomes = _provider(monkeypatch)._apply_sharing_plan(_plan(_change()), dry_run=True)

    assert outcomes
    assert all(outcome.details.get("dry_run") is True for outcome in outcomes)


def test_apply_sharing_empty_plan_returns_empty_list(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _provider(monkeypatch)._apply_sharing_plan(_plan()) == []


def test_apply_sharing_import_error_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _provider(monkeypatch)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.recordv3", None)
    monkeypatch.setattr(provider, "_create_shared_folder", lambda **_kwargs: "SF_UID")
    monkeypatch.setattr(provider, "_discover_marker_records", lambda: [])
    change = _change(
        resource_type="sharing_shared_folder",
        after={"path": "Shared Projects"},
    )

    with pytest.raises(CapabilityError):
        provider._apply_sharing_plan(_plan(change))


def test_apply_sharing_conflict_is_detected(monkeypatch: pytest.MonkeyPatch) -> None:
    outcomes = _provider(monkeypatch)._apply_sharing_plan(
        _plan(_change(ChangeKind.CONFLICT, reason="blocked"))
    )

    assert outcomes[0].action == "conflict"
    assert outcomes[0].details == {"reason": "blocked"}


def test_apply_sharing_noop_when_live_matches_desired(monkeypatch: pytest.MonkeyPatch) -> None:
    outcomes = _provider(monkeypatch)._apply_sharing_plan(_plan(_change(ChangeKind.NOOP)))

    assert outcomes[0].action == "noop"
