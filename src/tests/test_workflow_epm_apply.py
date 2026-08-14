"""Tests for workflow_epm apply methods."""

from __future__ import annotations

import sys

import pytest

from keeper_manifest.core import CapabilityError, Change, ChangeKind, Plan
from keeper_manifest.providers._commander_mixins import workflow_epm as workflow_epm_mixin
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def _plan(*changes: Change) -> Plan:
    return Plan("workflow-apply", list(changes), [c.uid_ref or "" for c in changes])


def _change(kind: ChangeKind = ChangeKind.CREATE, *, reason: str | None = None) -> Change:
    return Change(
        kind=kind,
        uid_ref="workflow.1",
        resource_type="workflow",
        title="Workflow One",
        keeper_uid="REC_UID",
        after={"record_uid_ref": "REC_UID", "approvals_needed": 1},
        reason=reason,
    )


def _provider(monkeypatch: pytest.MonkeyPatch) -> CommanderCliProvider:
    monkeypatch.setattr(
        workflow_epm_mixin,
        "_ensure_keepercommander_version_for_apply",
        lambda: None,
    )
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    setattr(provider, "_manifest_source", {})
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: object())
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda fn: fn())
    return provider


def test_apply_workflow_epm_dry_run_returns_dry_run_outcomes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outcomes = _provider(monkeypatch).apply_workflow_plan(_plan(_change()), dry_run=True)

    assert outcomes
    assert all(outcome.details.get("dry_run") is True for outcome in outcomes)


def test_apply_workflow_epm_empty_plan_returns_empty_list(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert _provider(monkeypatch).apply_workflow_plan(_plan()) == []


def test_apply_workflow_epm_import_error_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _provider(monkeypatch)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.workflow.config_commands", None)

    with pytest.raises(CapabilityError):
        provider.apply_workflow_plan(_plan(_change()))


def test_apply_workflow_epm_conflict_is_detected(monkeypatch: pytest.MonkeyPatch) -> None:
    outcomes = _provider(monkeypatch).apply_workflow_plan(
        _plan(_change(ChangeKind.CONFLICT, reason="blocked"))
    )

    assert outcomes[0].action == "conflict"
    assert outcomes[0].details == {"reason": "blocked"}


def test_apply_workflow_epm_noop_when_live_matches_desired(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outcomes = _provider(monkeypatch).apply_workflow_plan(_plan(_change(ChangeKind.NOOP)))

    assert outcomes[0].action == "noop"
