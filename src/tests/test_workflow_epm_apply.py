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


def test_a2_05_c7_run_commander_verb_scoped_readiness_without_blanket_sync(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import types
    from typing import Any

    from keepercommander.params import KeeperParams

    from keeper_manifest.providers._commander_mixins.workflow_epm_command import (
        _run_commander_verb,
    )

    vault_syncs: list[Any] = []
    enterprise_queries: list[Any] = []

    def fake_sync_down(params: KeeperParams) -> None:
        vault_syncs.append(params)
        params.record_cache["REC_UID"] = {"record_uid": "REC_UID"}

    def fake_query_enterprise(params: KeeperParams) -> None:
        enterprise_queries.append(params)
        params.enterprise = {"nodes": [{"node_id": 1, "data": {}}]}

    monkeypatch.setattr("keepercommander.api.sync_down", fake_sync_down)
    monkeypatch.setattr("keepercommander.api.query_enterprise", fake_query_enterprise)

    # 1) Enterprise-backed audit_alerts hydrates enterprise ONLY (C7: zero vault sync_down!).
    ent_params = KeeperParams()
    ent_params.session_token = "ent-only-session-tok"  # pragma: allowlist secret

    class FakeAlertCmd:
        def execute(self, params: KeeperParams, **_kwargs: Any) -> str:
            assert params.enterprise is not None
            return "ok"

    fake_alerts = types.ModuleType("keepercommander.commands.audit_alerts")
    fake_alerts.AuditAlertAdd = FakeAlertCmd  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.audit_alerts", fake_alerts)

    _run_commander_verb(
        lambda fn: fn(),
        lambda: ent_params,
        command_module="keepercommander.commands.audit_alerts",
        command_name="AuditAlertAdd",
        kwargs={"name": "alert-1"},
        change=_change(),
        cache={},
        cache_key="AuditAlertAdd",
        failure_label="audit-alert test",
        next_action="verify",
    )
    assert len(enterprise_queries) == 1
    assert vault_syncs == [], "C7 violation: enterprise command must not trigger blanket sync_down"

    # 2) Vault-backed workflow.config_commands hydrates cold vault once, skips when populated.
    vault_params = KeeperParams()
    vault_params.session_token = "vault-only-session-tok"  # pragma: allowlist secret
    enterprise_queries.clear()

    class FakeWorkflowCreate:
        def execute(self, params: KeeperParams, **_kwargs: Any) -> str:
            assert "REC_UID" in params.record_cache
            return "wf-1"

    fake_wf = types.ModuleType("keepercommander.commands.workflow.config_commands")
    fake_wf.WorkflowCreateCommand = FakeWorkflowCreate  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.workflow.config_commands", fake_wf)

    _run_commander_verb(
        lambda fn: fn(),
        lambda: vault_params,
        command_module="keepercommander.commands.workflow.config_commands",
        command_name="WorkflowCreateCommand",
        kwargs={"record": "REC_UID"},
        change=_change(),
        cache={},
        cache_key="WorkflowCreateCommand",
        failure_label="workflow test",
        next_action="verify",
    )
    assert len(vault_syncs) == 1
    assert enterprise_queries == []

    # Second call with populated record_cache performs zero additional sync_down calls.
    vault_syncs.clear()
    _run_commander_verb(
        lambda fn: fn(),
        lambda: vault_params,
        command_module="keepercommander.commands.workflow.config_commands",
        command_name="WorkflowCreateCommand",
        kwargs={"record": "REC_UID"},
        change=_change(),
        cache={},
        cache_key="WorkflowCreateCommand",
        failure_label="workflow test",
        next_action="verify",
    )
    assert vault_syncs == []


def test_jit_workflow_kwargs_warns_on_reason_or_ticket_without_approvals(
    caplog: pytest.LogCaptureFixture,
) -> None:
    from keeper_manifest.providers._commander_mixins.workflow_epm_jit import _jit_workflow_kwargs

    change = _change()
    change.after = {
        "target_record_uid": "REC_UID",
        "approval_mode": "auto",
        "require_reason": True,
        "duration_minutes": 30,
    }
    with caplog.at_level("WARNING"):
        kwargs = _jit_workflow_kwargs(change)
    assert kwargs is not None
    assert kwargs["approvals_needed"] == 0
    assert kwargs["require_reason"] is True
    assert any("KC-1596" in rec.message for rec in caplog.records)
