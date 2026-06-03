"""Tests for vault apply methods."""

from __future__ import annotations

import sys

import pytest

from keeper_manifest.core import CapabilityError, Change, ChangeKind, Plan
from keeper_manifest.providers._commander_mixins import vault as vault_mixin
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def _plan(*changes: Change) -> Plan:
    return Plan("vault-apply", list(changes), [c.uid_ref or "" for c in changes])


def _change(
    kind: ChangeKind = ChangeKind.CREATE,
    *,
    uid_ref: str = "login.1",
    resource_type: str = "login",
    after: dict[str, object] | None = None,
    reason: str | None = None,
) -> Change:
    return Change(
        kind=kind,
        uid_ref=uid_ref,
        resource_type=resource_type,
        title=uid_ref,
        after=after if after is not None else {"type": "login", "title": "Login One"},
        reason=reason,
    )


def _provider(monkeypatch: pytest.MonkeyPatch) -> CommanderCliProvider:
    monkeypatch.setattr(vault_mixin, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(vault_mixin, "_detect_unsupported_capabilities", lambda *_a, **_k: [])
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    setattr(provider, "_manifest_source", {})
    setattr(provider, "_folder_uid", "folder-uid")
    return provider


def test_apply_vault_dry_run_returns_dry_run_outcomes(monkeypatch: pytest.MonkeyPatch) -> None:
    outcomes = _provider(monkeypatch)._apply_vault_plan(_plan(_change()), dry_run=True)

    assert outcomes
    assert all(outcome.details.get("dry_run") is True for outcome in outcomes)


def test_apply_vault_empty_plan_returns_empty_list(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _provider(monkeypatch)._apply_vault_plan(_plan()) == []


def test_apply_vault_import_error_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _provider(monkeypatch)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.recordv3", None)

    with pytest.raises(CapabilityError):
        provider._apply_vault_plan(_plan(_change()))


def test_apply_vault_conflict_is_detected(monkeypatch: pytest.MonkeyPatch) -> None:
    outcomes = _provider(monkeypatch)._apply_vault_plan(
        _plan(_change(ChangeKind.CONFLICT, reason="blocked"))
    )

    assert outcomes[0].action == "conflict"
    assert outcomes[0].details == {"reason": "blocked"}


def test_apply_vault_noop_when_live_matches_desired(monkeypatch: pytest.MonkeyPatch) -> None:
    outcomes = _provider(monkeypatch)._apply_vault_plan(_plan(_change(ChangeKind.NOOP)))

    assert outcomes[0].action == "noop"
