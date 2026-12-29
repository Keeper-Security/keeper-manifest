"""Dispatch contracts for Commander-backed provider helpers (offline).

The production type is :class:`keeper_manifest.providers.commander_cli.CommanderCliProvider`
(parent briefs sometimes shorten this to ``CommanderCli``). These tests monkeypatch
Commander modules and ``_run_cmd`` to capture argv/kwargs - no live tenant I/O.
"""

from __future__ import annotations

import sys
import types
from typing import Any

import pytest

import keeper_manifest.providers.commander_cli as commander_cli
from keeper_manifest.core import CapabilityError, Change, ChangeKind, build_plan
from keeper_manifest.providers.commander_cli import (
    _PAM_EXTENDED_ROTATION_SCHEDULE,
    CommanderCliProvider,
)


def _provider(monkeypatch: pytest.MonkeyPatch) -> CommanderCliProvider:
    monkeypatch.setattr(
        "keeper_manifest.providers.commander_cli.resolve_safe_keeper_executable",
        lambda _bin: "/usr/bin/keeper",
    )
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    return CommanderCliProvider(folder_uid="folder-uid")


def test_apply_ai_agent_plan_raises_capability_error(monkeypatch: pytest.MonkeyPatch) -> None:
    provider = _provider(monkeypatch)
    plan = build_plan("ai-agent", [], [])
    with pytest.raises(CapabilityError) as exc_info:
        provider.apply_ai_agent_plan(plan)
    assert "ai-agent.v1 declarative apply is unavailable" in exc_info.value.reason
    assert exc_info.value.next_action == (
        "use validate/plan/mock apply now; recheck when the Keeper AI Agent lifecycle writer ships"
    )


def test_apply_rotation_plan_dispatches_rotation_edit_kwargs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    user_uid = "UserRecUidCanonical001"
    params = types.SimpleNamespace(
        record_cache={user_uid: {"record_uid": user_uid}},
        record_owner_cache={user_uid: types.SimpleNamespace(owner=True)},
    )
    seen: list[tuple[object, dict[str, Any]]] = []

    class _FakeRotationCommand:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            seen.append((params_arg, kwargs))

    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.discoveryrotation",
        types.SimpleNamespace(PAMCreateRecordRotationCommand=_FakeRotationCommand),
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_facade.keeper_api_module",
        lambda: types.SimpleNamespace(sync_down=lambda _p: None),
    )
    provider = _provider(monkeypatch)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda fn: fn())
    plan = build_plan(
        "rotation",
        [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="pam.user",
                resource_type="rotation_policy",
                title="daily",
                after={
                    "record_uid_ref": user_uid,
                    "schedule_type": "ON_DEMAND",
                },
            )
        ],
        ["pam.user"],
    )

    outcomes = provider.apply_rotation_plan(plan)

    assert outcomes[0].action == "update"
    assert seen == [(params, {"record_name": user_uid, "force": True, "on_demand": True})]


def test_apply_pam_extended_rotation_schedule_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """rotation_schedule changes must raise CapabilityError before any live state is touched.

    Named rotation-schedule API is absent in Commander 18.0.0 - PAMCreateRecordRotationCommand
    is per-record only.  The fail-fast guard fires even for dry_run=True so operators learn
    about the gap during planning rather than mid-apply.
    """
    provider = _provider(monkeypatch)
    plan = build_plan(
        "pam-extended",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="sched.daily",
                resource_type=_PAM_EXTENDED_ROTATION_SCHEDULE,
                title="daily-scan",
                after={
                    "name": "daily-scan",
                    "cron_expr": "0 3 * * *",
                    "config_uid_ref": "CFG_UID",
                },
            )
        ],
        ["sched.daily"],
    )

    with pytest.raises(CapabilityError) as exc_info:
        provider.apply_pam_extended_plan(plan, dry_run=True)

    assert "upstream-gap" in exc_info.value.reason
    assert "pam rotation edit" in (exc_info.value.next_action or "")


def test_apply_pam_extended_discovery_rule_dry_run_records_argv(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """discovery_rule dry_run should emit commander_argv pointing to PAMGatewayActionDiscoverRuleAddCommand."""
    provider = _provider(monkeypatch)
    plan = build_plan(
        "pam-extended",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="dr-corp-01",
                resource_type="pam_extended_discovery_rule",
                title="scan-corp",
                after={
                    "name": "scan-corp",
                    "target_cidr": "10.0.0.0/16",
                    "protocol": "ssh",
                    "gateway_uid_ref": "GW-TEST-01",
                    "rule_action": "add",
                    "priority": 1,
                },
            )
        ],
        ["dr-corp-01"],
    )

    outcomes = provider.apply_pam_extended_plan(plan, dry_run=True)

    assert outcomes[0].action == "create"
    argv = outcomes[0].details.get("commander_argv", [])
    assert argv[:5] == ["pam", "action", "discover", "rule", "add"]
    assert "--gateway" in argv
    assert "GW-TEST-01" in argv
    assert "--statement" in argv
    stmt_idx = argv.index("--statement")
    assert "pamMachine" in argv[stmt_idx + 1]
    assert "10.0.0.0/16" in argv[stmt_idx + 1]


def test_apply_workflow_plan_dispatches_workflow_create_kwargs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = types.SimpleNamespace()
    seen: list[tuple[object, dict[str, Any]]] = []

    class _FakeWorkflowCreateCommand:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            seen.append((params_arg, kwargs))

    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.workflow.config_commands",
        types.SimpleNamespace(WorkflowCreateCommand=_FakeWorkflowCreateCommand),
    )
    provider = _provider(monkeypatch)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda fn: fn())
    plan = build_plan(
        "workflow",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="wf.checkout",
                resource_type="workflow",
                title="checkout",
                after={"record_uid_ref": "REC_UID", "checkout": True},
            )
        ],
        ["wf.checkout"],
    )

    outcomes = provider.apply_workflow_plan(plan)

    assert outcomes[0].action == "create"
    assert outcomes[0].keeper_uid == "REC_UID"
    kwargs = seen[0][1]
    assert kwargs["record"] == "REC_UID"
    assert kwargs["checkout"] is True


def test_apply_saas_rotation_plan_dispatches_saas_config_kwargs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = types.SimpleNamespace()
    seen: list[tuple[object, dict[str, Any]]] = []

    class _FakeSaasConfigCommand:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            seen.append((params_arg, kwargs))

    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.pam_saas.config",
        types.SimpleNamespace(PAMActionSaasConfigCommand=_FakeSaasConfigCommand),
    )
    provider = _provider(monkeypatch)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda fn: fn())
    plan = build_plan(
        "saas-rotation",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="saas.cfg",
                resource_type="saas_rotation_config",
                title="aws",
                after={"gateway": "GW_UID", "plugin": "aws"},
            )
        ],
        ["saas.cfg"],
    )

    outcomes = provider.apply_saas_rotation_plan(plan)

    assert outcomes[0].action == "create"
    kwargs = seen[0][1]
    assert kwargs["gateway"] == "GW_UID"
    assert kwargs["plugin"] == "aws"
    assert kwargs["do_create"] is True


def test_apply_epm_policy_plan_dispatches_pedm_policy_add_kwargs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # enterprise={} skips _hydrate_enterprise_session (avoids real KeeperParams).
    params = types.SimpleNamespace(enterprise={})
    seen: list[tuple[object, dict[str, Any]]] = []

    class _FakePedmPolicyAddCommand:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            seen.append((params_arg, kwargs))

    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.pedm.pedm_admin",
        types.SimpleNamespace(PedmPolicyAddCommand=_FakePedmPolicyAddCommand),
    )
    provider = _provider(monkeypatch)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda fn: fn())
    plan = build_plan(
        "epm-policy",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="epm.rule1",
                resource_type="epm_policy",
                title="rule-one",
                after={"name": "rule-one", "policy_type": "elevation"},
            )
        ],
        ["epm.rule1"],
    )

    outcomes = provider.apply_epm_policy_plan(plan)

    assert outcomes[0].action == "create"
    kwargs = seen[0][1]
    assert kwargs["policy_name"] == "rule-one"
    assert kwargs["policy_type"] == "elevation"


def test_export_pam_project_json_dispatches_native_export_argv(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(commander_cli, "_supports_pam_project_export", lambda: True)
    provider = _provider(monkeypatch)
    captured: list[list[str]] = []

    def fake_run_cmd(argv: list[str]) -> str:
        captured.append(list(argv))
        return '{"records": [], "project_uid": "native"}'

    monkeypatch.setattr(provider, "_run_cmd", fake_run_cmd)

    payload = provider.export_pam_project_json("PROJ_UID")

    assert captured == [["pam", "project", "export", "--project-uid", "PROJ_UID"]]
    assert payload["project_uid"] == "native"
