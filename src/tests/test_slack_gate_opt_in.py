"""Slack approval gate escalation validation."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from keeper_manifest.core.models_slack_gate import SlackApprovalGateManifestV1


def test_auto_approve_without_opt_in_raises() -> None:
    with pytest.raises(
        ValidationError,
        match=("on_timeout: auto_approve requires require_explicit_approval_opt_in: true"),
    ):
        SlackApprovalGateManifestV1.model_validate(
            {
                "schema": "slack-approval-gate.v1",
                "name": "slack",
                "gates": [
                    {
                        "name": "prod",
                        "channel": "CDEMO00000000000",
                        "on_timeout": "auto_approve",
                    }
                ],
            }
        )


def test_auto_approve_with_opt_in_passes() -> None:
    manifest = SlackApprovalGateManifestV1.model_validate(
        {
            "schema": "slack-approval-gate.v1",
            "name": "slack",
            "gates": [
                {
                    "name": "prod",
                    "channel": "CDEMO00000000000",
                    "on_timeout": "auto_approve",
                    "require_explicit_approval_opt_in": True,
                }
            ],
        }
    )

    assert manifest.gates[0].require_explicit_approval_opt_in is True


def test_a2_01_slack_gate_apply_uses_audit_alert_recipients_and_hydrates_enterprise(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import argparse
    import sys
    import types
    from typing import Any

    from keepercommander.commands.audit_alerts import (
        AuditAlertAdd,
        AuditAlertEdit,
        AuditAlertRecipients,
    )
    from keepercommander.params import KeeperParams

    from keeper_manifest.core.diff import Change, ChangeKind
    from keeper_manifest.core.planner import build_plan
    from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
        apply_slack_gate_plan,
    )

    def _all_parser_dests(parser: argparse.ArgumentParser) -> set[str]:
        dests = {a.dest for a in parser._actions}
        for a in parser._actions:
            if isinstance(a, argparse._SubParsersAction):
                for sub in a.choices.values():
                    dests.update(_all_parser_dests(sub))
        return dests

    add_dests = _all_parser_dests(AuditAlertAdd().get_parser())
    edit_dests = _all_parser_dests(AuditAlertEdit().get_parser())
    recip_dests = _all_parser_dests(AuditAlertRecipients().get_parser())
    assert "webhook" not in add_dests
    assert "webhook" in recip_dests

    cold_params = KeeperParams()
    cold_params.session_token = "slack-gate-session-tok"  # pragma: allowlist secret
    assert cold_params.enterprise is None

    enterprise_queries: list[Any] = []

    def fake_query_enterprise(params: Any) -> None:
        enterprise_queries.append(params)
        params.enterprise = {"nodes": [{"node_id": 1, "data": {}}]}

    rec_uid = "REC_UID_1_AAAAAAAAAAAA"
    monkeypatch.setattr("keepercommander.api.query_enterprise", fake_query_enterprise)

    def _sync_cold(p: Any) -> None:
        p.record_cache.setdefault(rec_uid, {"record_uid": rec_uid})
        owners = getattr(p, "record_owner_cache", None)
        if not isinstance(owners, dict):
            p.record_owner_cache = {}
        p.record_owner_cache[rec_uid] = types.SimpleNamespace(owner=True)

    monkeypatch.setattr("keepercommander.api.sync_down", _sync_cold)

    alert_calls: list[tuple[str, dict[str, Any]]] = []
    live_alerts: list[dict[str, Any]] = []

    class FakeWorkflowCmd:
        def execute(self, params: Any, **kwargs: Any) -> None:
            alert_calls.append(("workflow", dict(kwargs)))

    class CheckingAuditAlertAdd:
        def execute(self, params: Any, **kwargs: Any) -> None:
            assert params.enterprise is not None, "enterprise must be hydrated before AuditAlertAdd"
            assert set(kwargs) <= add_dests, (
                f"unsupported AuditAlertAdd kwargs: {set(kwargs) - add_dests}"
            )
            alert_calls.append(("AuditAlertAdd", dict(kwargs)))
            live_alerts.append(
                {
                    "id": 1,
                    "name": str(kwargs.get("name") or ""),
                    "filter": {},
                    "recipients": [],
                }
            )

    class CheckingAuditAlertEdit:
        def execute(self, params: Any, **kwargs: Any) -> None:
            assert params.enterprise is not None
            assert set(kwargs) <= edit_dests, (
                f"unsupported AuditAlertEdit kwargs: {set(kwargs) - edit_dests}"
            )
            alert_calls.append(("AuditAlertEdit", dict(kwargs)))

    class CheckingAuditAlertRecipients:
        def execute(self, params: Any, **kwargs: Any) -> None:
            assert params.enterprise is not None
            assert set(kwargs) <= recip_dests, (
                f"unsupported AuditAlertRecipients kwargs: {set(kwargs) - recip_dests}"
            )
            alert_calls.append(("AuditAlertRecipients", dict(kwargs)))
            if live_alerts and kwargs.get("action") == "add" and kwargs.get("webhook"):
                live_alerts[0]["recipients"] = [
                    {
                        "id": 1,
                        "name": str(kwargs.get("name") or "prod-gate-webhook"),
                        "webhook": {"url": str(kwargs["webhook"])},
                    }
                ]

    fake_wf = types.ModuleType("keepercommander.commands.workflow.config_commands")
    fake_wf.WorkflowCreateCommand = FakeWorkflowCmd  # type: ignore[attr-defined]
    fake_wf.WorkflowUpdateCommand = FakeWorkflowCmd  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.workflow.config_commands", fake_wf)

    class FakeAuditSettingMixin:
        @staticmethod
        def invalidate_alerts() -> None:
            return None

        @staticmethod
        def load_settings(params: Any, reload: bool = False) -> dict[str, Any]:
            _ = reload
            assert params.enterprise is not None
            return {"AuditAlertFilter": [dict(row) for row in live_alerts]}

        @staticmethod
        def get_alert_configuration(params: Any, target: str) -> dict[str, Any]:
            assert params.enterprise is not None
            return (
                dict(live_alerts[0])
                if live_alerts
                else {"id": 1, "name": str(target), "recipients": []}
            )

    fake_alerts = types.ModuleType("keepercommander.commands.audit_alerts")
    fake_alerts.AuditSettingMixin = FakeAuditSettingMixin  # type: ignore[attr-defined]
    fake_alerts.AuditAlertAdd = CheckingAuditAlertAdd  # type: ignore[attr-defined]
    fake_alerts.AuditAlertEdit = CheckingAuditAlertEdit  # type: ignore[attr-defined]
    fake_alerts.AuditAlertRecipients = CheckingAuditAlertRecipients  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.audit_alerts", fake_alerts)

    provider = types.SimpleNamespace(
        _with_keeper_session_refresh=lambda fn: fn(),
        _get_keeper_params=lambda: cold_params,
    )
    webhook_url = "https://hooks.slack.example/services/T000/B000/gate"
    create_plan = build_plan(
        "slack-gates",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="gate.prod",
                resource_type="slack_gate",
                title="Prod Gate",
                after={
                    "name": "prod-gate",
                    "record_uid": rec_uid,
                    "webhook_url": webhook_url,
                },
            )
        ],
        ["gate.prod"],
    )
    outcomes = apply_slack_gate_plan(provider, create_plan, dry_run=False)
    assert outcomes[0].action == "create"
    assert len(enterprise_queries) == 1
    assert ("AuditAlertAdd", {"name": "prod-gate"}) in alert_calls
    recip_create = [kw for name, kw in alert_calls if name == "AuditAlertRecipients"]
    assert len(recip_create) == 1
    assert recip_create[0]["target"] == "1"
    assert recip_create[0]["action"] == "add"
    assert recip_create[0]["webhook"] == webhook_url

    live_alerts[0]["recipients"] = [
        {
            "id": 1,
            "name": "prod-gate-webhook",
            "webhook": {"url": "https://hooks.slack.example/old"},
        }
    ]
    alert_calls.clear()
    update_plan = build_plan(
        "slack-gates",
        [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="gate.prod",
                resource_type="slack_gate",
                title="Prod Gate",
                keeper_uid=rec_uid,
                before={"name": "prod-gate", "webhook_url": "https://hooks.slack.example/old"},
                after={
                    "name": "prod-gate",
                    "record_uid": rec_uid,
                    "webhook_url": webhook_url,
                },
            )
        ],
        ["gate.prod"],
    )
    upd_outcomes = apply_slack_gate_plan(provider, update_plan, dry_run=False)
    assert upd_outcomes[0].action == "update"
    recip_update = [kw for name, kw in alert_calls if name == "AuditAlertRecipients"]
    assert len(recip_update) == 1
    assert recip_update[0]["target"] == "1"
    assert recip_update[0]["webhook"] == webhook_url


def test_c1b_04_slack_gate_webhook_update_reconciles_owned_recipient_against_pinned_sdk(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import copy
    import sys
    import types
    from typing import Any

    from keepercommander.commands import audit_alerts
    from keepercommander.params import KeeperParams

    from keeper_manifest.core.diff import Change, ChangeKind
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.core.planner import build_plan
    from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
        apply_slack_gate_plan,
    )

    gate_name = "prod-slack-gate"
    old_url = "https://hooks.slack.example/services/T000/B000/old"
    new_url_1 = "https://hooks.slack.example/services/T000/B000/new1"
    new_url_2 = "https://hooks.slack.example/services/T000/B000/new2"
    other_hook = "https://pagerduty.example/webhook"

    state: dict[str, Any] = {
        "id": 5,
        "name": gate_name,
        "filter": {},
        "recipients": [
            {"id": 1, "name": f"{gate_name}-webhook", "webhook": {"url": old_url}},
            {"id": 2, "name": "oncall-email", "email": "oncall@example.test"},
            {"id": 3, "name": "pagerduty-hook", "webhook": {"url": other_hook}},
        ],
    }
    workflow_mutations: list[tuple[str, dict[str, Any]]] = []
    put_settings_calls: list[dict[str, Any]] = []

    class RecordingWorkflowCreate:
        def execute(self, _params: Any, **kwargs: Any) -> None:
            workflow_mutations.append(("WorkflowCreateCommand", dict(kwargs)))

    class RecordingWorkflowUpdate:
        def execute(self, _params: Any, **kwargs: Any) -> None:
            workflow_mutations.append(("WorkflowUpdateCommand", dict(kwargs)))

    fake_wf = types.ModuleType("keepercommander.commands.workflow.config_commands")
    fake_wf.WorkflowCreateCommand = RecordingWorkflowCreate  # type: ignore[attr-defined]
    fake_wf.WorkflowUpdateCommand = RecordingWorkflowUpdate  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.workflow.config_commands", fake_wf)

    def _communicate(_params: Any, rq: dict[str, Any]) -> Any:
        if rq.get("command") == "get_audit_event_dimensions":
            return {"dimensions": {"audit_event_type": []}}
        if rq.get("command") == "get_enterprise_setting":
            return {"AuditAlertFilter": [copy.deepcopy(state)]}
        if rq.get("command") == "put_enterprise_setting" and rq.get("type") == "AuditAlertFilter":
            put_settings_calls.append(copy.deepcopy(rq["settings"]))
            state.clear()
            state.update(copy.deepcopy(rq["settings"]))
        return {"result": "success"}

    def _get_alert_cfg(_params: Any, target: str) -> dict[str, Any]:
        if target in {str(state.get("id")), state.get("name")}:
            return copy.deepcopy(state)
        raise Exception(f'Alert with name "{target}" not found')

    monkeypatch.setattr(
        audit_alerts.AuditSettingMixin,
        "load_settings",
        staticmethod(lambda _params, reload=False: {"AuditAlertFilter": [copy.deepcopy(state)]}),
    )
    monkeypatch.setattr(
        audit_alerts.AuditSettingMixin,
        "get_alert_configuration",
        staticmethod(_get_alert_cfg),
    )
    monkeypatch.setattr(
        audit_alerts.AuditSettingMixin,
        "invalidate_alerts",
        staticmethod(lambda: None),
    )
    monkeypatch.setattr(audit_alerts.AuditAlertView, "execute", lambda *_a, **_k: None)
    monkeypatch.setattr(audit_alerts.api, "communicate", _communicate)
    monkeypatch.setattr("keepercommander.api.sync_down", lambda _p: None)

    rec_uid = "REC_UID_1_AAAAAAAAAAAA"
    params = KeeperParams()
    params.session_token = "slack-c1b04-session"  # pragma: allowlist secret
    params.enterprise = {"nodes": [{"node_id": 1, "data": {}}]}
    params.record_cache = {rec_uid: {"record_uid": rec_uid}}
    params.record_owner_cache = {rec_uid: types.SimpleNamespace(owner=True)}

    provider = types.SimpleNamespace(
        _with_keeper_session_refresh=lambda fn: fn(),
        _get_keeper_params=lambda: params,
    )

    # (a) & (b): Repeated UPDATE edits owned recipient in place, removes old URL, preserves unrelated recipients.
    for prev_url, target_url in ((old_url, new_url_1), (new_url_1, new_url_2)):
        plan = build_plan(
            "slack-gates",
            [
                Change(
                    kind=ChangeKind.UPDATE,
                    uid_ref="gate.prod",
                    resource_type="slack_gate",
                    title=gate_name,
                    keeper_uid=rec_uid,
                    before={"name": gate_name, "record_uid": rec_uid, "webhook_url": prev_url},
                    after={"name": gate_name, "record_uid": rec_uid, "webhook_url": target_url},
                )
            ],
            ["gate.prod"],
        )
        outcomes = apply_slack_gate_plan(provider, plan, dry_run=False)
        assert outcomes[0].action == "update"
        assert len(state["recipients"]) == 3
        by_name = {r["name"]: r for r in state["recipients"]}
        assert by_name[f"{gate_name}-webhook"]["id"] == 1
        assert by_name[f"{gate_name}-webhook"]["webhook"]["url"] == target_url
        assert by_name["oncall-email"]["email"] == "oncall@example.test"
        assert by_name["pagerduty-hook"]["webhook"]["url"] == other_hook
        urls = [r.get("webhook", {}).get("url") for r in state["recipients"] if "webhook" in r]
        assert prev_url not in urls

    # (c): Alert rename ("prod-slack-gate" -> "renamed-slack-gate") renames owned recipient in place.
    renamed_gate = "renamed-slack-gate"
    renamed_url = "https://hooks.slack.example/services/T000/B000/renamed"
    rename_plan = build_plan(
        "slack-gates",
        [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="gate.prod",
                resource_type="slack_gate",
                title=renamed_gate,
                keeper_uid=rec_uid,
                before={"name": gate_name, "record_uid": rec_uid, "webhook_url": new_url_2},
                after={"name": renamed_gate, "record_uid": rec_uid, "webhook_url": renamed_url},
            )
        ],
        ["gate.prod"],
    )
    apply_slack_gate_plan(provider, rename_plan, dry_run=False)
    assert state["name"] == renamed_gate
    assert len(state["recipients"]) == 3
    by_name_renamed = {r["name"]: r for r in state["recipients"]}
    assert f"{gate_name}-webhook" not in by_name_renamed
    assert by_name_renamed[f"{renamed_gate}-webhook"]["webhook"]["url"] == renamed_url

    # (d): Existing alert with 0 managed webhook recipients adds f"{name}-webhook" cleanly on UPDATE.
    state.clear()
    state.update(
        {
            "id": 6,
            "name": "fresh-gate",
            "filter": {},
            "recipients": [{"id": 2, "name": "oncall-email", "email": "oncall@example.test"}],
        }
    )
    zero_plan = build_plan(
        "slack-gates",
        [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="gate.fresh",
                resource_type="slack_gate",
                title="fresh-gate",
                keeper_uid=rec_uid,
                before={"name": "fresh-gate", "record_uid": rec_uid},
                after={"name": "fresh-gate", "record_uid": rec_uid, "webhook_url": new_url_1},
            )
        ],
        ["gate.fresh"],
    )
    apply_slack_gate_plan(provider, zero_plan, dry_run=False)
    assert len(state["recipients"]) == 2
    by_name_zero = {r["name"]: r for r in state["recipients"]}
    assert by_name_zero["fresh-gate-webhook"]["webhook"]["url"] == new_url_1
    assert by_name_zero["oncall-email"]["email"] == "oncall@example.test"

    # (e): Ambiguous state (2 recipients with owned webhook name) fails closed BEFORE WorkflowUpdateCommand or AuditAlertEdit!
    state.clear()
    state.update(
        {
            "id": 7,
            "name": "ambig-gate",
            "filter": {},
            "recipients": [
                {"id": 1, "name": "ambig-gate-webhook", "webhook": {"url": old_url}},
                {"id": 2, "name": "ambig-gate-webhook", "webhook": {"url": new_url_1}},
            ],
        }
    )
    workflow_mutations.clear()
    put_settings_calls.clear()
    ambig_plan = build_plan(
        "slack-gates",
        [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="gate.ambig",
                resource_type="slack_gate",
                title="ambig-gate",
                keeper_uid=rec_uid,
                before={"name": "ambig-gate", "record_uid": rec_uid, "webhook_url": old_url},
                after={"name": "ambig-gate", "record_uid": rec_uid, "webhook_url": new_url_2},
            )
        ],
        ["gate.ambig"],
    )
    with pytest.raises(CapabilityError, match="ambiguous|multiple|duplicate"):
        apply_slack_gate_plan(provider, ambig_plan, dry_run=False)
    assert workflow_mutations == []
    assert put_settings_calls == []


def test_c1b_04_r3_slack_gate_provider_route_fails_closed_before_workflow_or_alert_writes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import copy
    import sys
    import types
    from types import SimpleNamespace
    from typing import Any

    from keepercommander.commands import audit_alerts

    from keeper_manifest.core.diff import Change, ChangeKind
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.core.planner import build_plan
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    old_url = "https://hooks.slack.example/services/T000/B000/old"
    new_url = "https://hooks.slack.example/services/T000/B000/new"
    workflow_mutations: list[tuple[str, dict[str, Any]]] = []
    put_settings_calls: list[dict[str, Any]] = []

    class RecordingWorkflowUpdate:
        def execute(self, _params: Any, **kwargs: Any) -> None:
            workflow_mutations.append(("WorkflowUpdateCommand", dict(kwargs)))

    fake_wf = types.ModuleType("keepercommander.commands.workflow.config_commands")
    fake_wf.WorkflowCreateCommand = RecordingWorkflowUpdate  # type: ignore[attr-defined]
    fake_wf.WorkflowUpdateCommand = RecordingWorkflowUpdate  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.workflow.config_commands", fake_wf)

    alerts: list[dict[str, Any]] = [
        {
            "id": 1,
            "name": "ambig-slack",
            "filter": {},
            "recipients": [
                {"id": 1, "name": "ambig-slack-webhook", "webhook": {"url": old_url}},
                {"id": 2, "name": "ambig-slack-webhook", "webhook": {"url": old_url}},
                {"id": 3, "name": "oncall-email", "email": "oncall@example.test"},
            ],
        },
        {
            "id": 2,
            "name": "gate-a",
            "filter": {},
            "recipients": [{"id": 1, "name": "gate-a-webhook", "webhook": {"url": old_url}}],
        },
        {
            "id": 3,
            "name": "gate-b",
            "filter": {},
            "recipients": [{"id": 1, "name": "gate-b-webhook", "webhook": {"url": new_url}}],
        },
    ]

    def _communicate(_p: Any, request: dict[str, Any]) -> dict[str, Any]:
        cmd = request["command"]
        if cmd == "get_audit_event_dimensions":
            return {"dimensions": {"audit_event_type": []}}
        if cmd == "get_enterprise_setting":
            return {"AuditAlertFilter": copy.deepcopy(alerts)}
        if cmd == "put_enterprise_setting":
            put_settings_calls.append(copy.deepcopy(request))
            return {"result": "success"}
        raise AssertionError(f"Unexpected fake API command: {cmd}")

    monkeypatch.setattr(audit_alerts.AuditSettingMixin, "SETTINGS", None)
    monkeypatch.setattr(audit_alerts.AuditSettingMixin, "EVENT_TYPES", None)
    monkeypatch.setattr(audit_alerts.AuditSettingMixin, "LAST_USERNAME", "")
    monkeypatch.setattr(audit_alerts.AuditSettingMixin, "LAST_ENTERPRISE_ID", 0)
    monkeypatch.setattr(audit_alerts.api, "communicate", _communicate)
    monkeypatch.setattr(audit_alerts.AuditAlertView, "execute", lambda *_a, **_k: None)

    rec_r3 = "REC_UID_1_AAAAAAAAAAAA"
    monkeypatch.setattr("keepercommander.api.sync_down", lambda _p: None)
    params = SimpleNamespace(
        enterprise={},
        license={"enterprise_id": 1},
        user="slack-admin",
        record_cache={rec_r3: {"record_uid": rec_r3}},
        record_owner_cache={rec_r3: SimpleNamespace(owner=True)},
    )
    cli_provider = CommanderCliProvider(keeper_bin="keeper")
    cli_provider._keeper_params = params

    # 1) Real _WorkflowEpmMixin -> _workflow_epm_handler() -> apply_slack_gate_plan refuses
    #    duplicate owned recipients + rename BEFORE WorkflowUpdateCommand or AuditAlertEdit.
    dup_rename_plan = build_plan(
        "slack-r3",
        [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="gate.ambig",
                resource_type="slack_gate",
                title="renamed-slack",
                keeper_uid=rec_r3,
                before={"name": "ambig-slack", "record_uid": rec_r3, "webhook_url": old_url},
                after={"name": "renamed-slack", "record_uid": rec_r3, "webhook_url": new_url},
            )
        ],
        ["gate.ambig"],
    )
    with pytest.raises(CapabilityError, match="ambiguous|multiple|duplicate"):
        cli_provider.apply_slack_gate_plan(dup_rename_plan, dry_run=False)
    assert workflow_mutations == []
    assert put_settings_calls == []
    assert alerts[0]["name"] == "ambig-slack"

    # 2) Rename target collision ("gate-a" -> "gate-b" when "gate-b" exists with id=3) fails closed
    #    BEFORE WorkflowUpdateCommand or AuditAlertEdit.
    collision_plan = build_plan(
        "slack-r3",
        [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="gate.a",
                resource_type="slack_gate",
                title="gate-b",
                keeper_uid=rec_r3,
                before={"name": "gate-a", "record_uid": rec_r3, "webhook_url": old_url},
                after={"name": "gate-b", "record_uid": rec_r3, "webhook_url": new_url},
            )
        ],
        ["gate.a"],
    )
    with pytest.raises(CapabilityError, match="collision|already exists"):
        cli_provider.apply_slack_gate_plan(collision_plan, dry_run=False)
    assert workflow_mutations == []
    assert put_settings_calls == []

    # 3) Non-live session with enterprise=None fails closed BEFORE WorkflowUpdateCommand or AuditAlertEdit.
    no_ent_provider = CommanderCliProvider(keeper_bin="keeper")
    no_ent_provider._keeper_params = SimpleNamespace(
        enterprise=None,
        license={"enterprise_id": 1},
        user="slack-admin",
        record_cache={rec_r3: {"record_uid": rec_r3}},
        record_owner_cache={rec_r3: SimpleNamespace(owner=True)},
    )
    single_upd_plan = build_plan(
        "slack-r3",
        [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="gate.a",
                resource_type="slack_gate",
                title="gate-a",
                keeper_uid=rec_r3,
                before={"name": "gate-a", "record_uid": rec_r3, "webhook_url": old_url},
                after={"name": "gate-a", "record_uid": rec_r3, "webhook_url": new_url},
            )
        ],
        ["gate.a"],
    )
    with pytest.raises(CapabilityError):
        no_ent_provider.apply_slack_gate_plan(single_upd_plan, dry_run=False)
    assert workflow_mutations == []
    assert put_settings_calls == []


def test_slack_gate_rejects_missing_approvers_before_posting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.integrations import slack_gate

    monkeypatch.setenv("SLACK_BOT_TOKEN", "xoxb-test-token")  # pragma: allowlist secret
    monkeypatch.delenv("SLACK_APPROVER_IDS", raising=False)
    posted: list[str] = []
    monkeypatch.setattr(
        slack_gate, "_post_approval_request", lambda *args, **kwargs: posted.append("posted") or "1"
    )

    with pytest.raises(slack_gate.SlackGateError, match="SLACK_APPROVER_IDS"):
        slack_gate.check_slack_gate("prod", "my-manifest", "C123")
    monkeypatch.setenv("SLACK_APPROVER_IDS", " , , ")
    with pytest.raises(slack_gate.SlackGateError, match="no valid approver IDs"):
        slack_gate.check_slack_gate("prod", "my-manifest", "C123")
    assert posted == []


def test_slack_gate_rejects_bad_quorum_before_posting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.integrations import slack_gate

    monkeypatch.setenv("SLACK_BOT_TOKEN", "xoxb-test-token")  # pragma: allowlist secret
    monkeypatch.setenv("SLACK_APPROVER_IDS", "U1")
    monkeypatch.setenv("SLACK_APPROVAL_QUORUM", "abc")
    posted: list[str] = []
    monkeypatch.setattr(
        slack_gate, "_post_approval_request", lambda *args, **kwargs: posted.append("posted") or "1"
    )

    with pytest.raises(slack_gate.SlackGateError, match="SLACK_APPROVAL_QUORUM"):
        slack_gate.check_slack_gate("prod", "my-manifest", "C123")
    assert posted == []


def test_slack_poll_reactions_rejection_beats_quorum(monkeypatch: pytest.MonkeyPatch) -> None:
    import json

    from keeper_manifest.integrations import slack_gate

    class _Resp:
        headers: dict[str, str] = {}

        def __enter__(self) -> _Resp:
            return self

        def __exit__(self, *args: object) -> bool:
            return False

        def read(self, _n: int = -1) -> bytes:
            return json.dumps(
                {
                    "ok": True,
                    "message": {
                        "reactions": [
                            {"name": "white_check_mark", "users": ["U1", "U2"], "count": 2},
                            {"name": "x", "users": ["U2"], "count": 1},
                        ]
                    },
                }
            ).encode("utf-8")

    monkeypatch.setattr(slack_gate, "safe_urlopen", lambda *_a, **_kw: _Resp())
    assert (
        slack_gate._poll_reactions(
            "C1", "1.0", "tok", 1, "block", approver_ids={"U1", "U2"}, quorum=1
        )
        is False
    )


def test_slack_poll_reactions_handles_ratelimited_and_raises_other_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import json

    from keeper_manifest.integrations import slack_gate

    sleeps: list[float] = []
    monkeypatch.setattr(slack_gate.time, "sleep", lambda s: sleeps.append(s))

    class _Resp:
        def __init__(self, body: dict[str, object], headers: dict[str, str] | None = None) -> None:
            self._body = json.dumps(body).encode("utf-8")
            self.headers = headers or {}

        def __enter__(self) -> _Resp:
            return self

        def __exit__(self, *args: object) -> bool:
            return False

        def read(self, _n: int = -1) -> bytes:
            return self._body

    responses = iter(
        [
            _Resp({"ok": False, "error": "ratelimited"}, headers={"Retry-After": "2"}),
            _Resp(
                {
                    "ok": True,
                    "message": {
                        "reactions": [{"name": "white_check_mark", "users": ["U1"], "count": 1}]
                    },
                }
            ),
        ]
    )

    monkeypatch.setattr(slack_gate, "safe_urlopen", lambda *_a, **_kw: next(responses))
    assert (
        slack_gate._poll_reactions("C1", "1.0", "tok", 1, "block", approver_ids={"U1"}, quorum=1)
        is True
    )
    assert sleeps == [2.0]

    monkeypatch.setattr(
        slack_gate,
        "safe_urlopen",
        lambda *_a, **_kw: _Resp({"ok": False, "error": "channel_not_found"}),
    )
    with pytest.raises(slack_gate.SlackGateError, match="channel_not_found"):
        slack_gate._poll_reactions("C1", "1.0", "tok", 1, "block", approver_ids={"U1"}, quorum=1)


def test_slack_poll_reactions_timeout_always_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.integrations import slack_gate

    with pytest.raises(slack_gate.SlackGateError, match="timed out"):
        slack_gate._poll_reactions("C1", "1.0", "tok", 0, "block", approver_ids={"U1"}, quorum=1)

    with pytest.raises(slack_gate.SlackGateError, match="auto-approve disabled"):
        slack_gate._poll_reactions(
            "C1", "1.0", "tok", 0, "auto_approve", approver_ids={"U1"}, quorum=1
        )

    assert (
        slack_gate._poll_reactions(
            "C1", "1.0", "tok", 0, "auto_reject", approver_ids={"U1"}, quorum=1
        )
        is False
    )

    monkeypatch.setenv("SLACK_BOT_TOKEN", "xoxb-test-token")  # pragma: allowlist secret
    monkeypatch.setenv("SLACK_APPROVER_IDS", "U1")
    monkeypatch.setattr(slack_gate, "_post_approval_request", lambda *a, **kw: "1.0")
    import itertools

    ticks = itertools.chain([100.0], itertools.repeat(200.0))
    monkeypatch.setattr(slack_gate.time, "time", lambda: next(ticks))
    with pytest.raises(slack_gate.SlackGateError, match="auto-approve disabled"):
        slack_gate.check_slack_gate(
            "prod",
            "my-manifest",
            "C123",
            timeout_minutes=1,
            on_timeout="auto_approve",
            require_explicit_approval_opt_in=True,
        )
