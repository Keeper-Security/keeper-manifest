"""keeper-workflow.v1 same-invocation NOOP readback regressions."""

from __future__ import annotations

import sys
import types
from typing import Any

import pytest

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.models_workflow import (
    WorkflowApprover,
    WorkflowConfig,
    WorkflowManifestV1,
)
from keeper_manifest.core.planner import Plan, build_plan
from keeper_manifest.core.workflow_diff import compute_workflow_diff
from keeper_manifest.providers._commander_mixins import workflow_epm as workflow_epm_mixin
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def test_workflow_create_populates_same_provider_discover_cache(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[object, dict[str, Any]]] = []

    class FakeWorkflowCreateCommand:
        def execute(self, params: object, **kwargs: Any) -> dict[str, Any]:
            calls.append((params, kwargs))
            return {"created_uid": "WF_CREATED"}

    class FakeWorkflowReadCommand:
        def execute(self, _params: object, **_kwargs: Any) -> None:
            raise RuntimeError("Record not found")

    class FakeWorkflowAddApproversCommand:
        def execute(self, _params: object, **_kwargs: Any) -> None:
            return None

    keepercommander = types.ModuleType("keepercommander")
    keepercommander.__path__ = []  # type: ignore[attr-defined]
    api = types.ModuleType("keepercommander.api")
    api.sync_down = lambda *_args, **_kwargs: None
    commands = types.ModuleType("keepercommander.commands")
    commands.__path__ = []  # type: ignore[attr-defined]
    workflow_pkg = types.ModuleType("keepercommander.commands.workflow")
    workflow_pkg.__path__ = []  # type: ignore[attr-defined]
    config_commands = types.ModuleType("keepercommander.commands.workflow.config_commands")
    config_commands.WorkflowCreateCommand = FakeWorkflowCreateCommand
    config_commands.WorkflowReadCommand = FakeWorkflowReadCommand
    config_commands.WorkflowAddApproversCommand = FakeWorkflowAddApproversCommand
    monkeypatch.setitem(sys.modules, "keepercommander", keepercommander)
    monkeypatch.setitem(sys.modules, "keepercommander.api", api)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", commands)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.workflow", workflow_pkg)
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.workflow.config_commands",
        config_commands,
    )
    monkeypatch.setattr(
        workflow_epm_mixin,
        "_ensure_keepercommander_version_for_apply",
        lambda: None,
    )

    manifest = WorkflowManifestV1(
        workflows=[
            WorkflowConfig(
                uid_ref="wf.prod",
                name="prod-access",
                resource_uid_ref="keeper-vault:records:REC_UID",
                approver_uid_refs=["keeper-workflow:approvers:ap.lead"],
            )
        ],
        approvers=[
            WorkflowApprover(
                uid_ref="ap.lead",
                name="Security Lead",
                email="lead@example.com",
            )
        ],
    )
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    provider._manifest_source = manifest.model_dump(mode="python", by_alias=True)  # type: ignore[attr-defined]
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: "PARAMS")
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda fn: fn())

    create_changes = compute_workflow_diff(manifest, {})
    workflow_changes = [
        change for change in create_changes if change.resource_type == "workflow_config"
    ]
    create_plan = build_plan(
        "keeper-workflow",
        workflow_changes,
        [change.uid_ref or "" for change in workflow_changes],
    )
    provider.apply_workflow_plan(create_plan)

    live = provider.discover_workflows(manifest)
    replan = Plan(
        "keeper-workflow",
        compute_workflow_diff(manifest, live),
        [change.uid_ref or "" for change in create_changes],
    )

    assert calls[0][1]["record"] == "REC_UID"
    assert live["REC_UID"]["created_uid"] == "WF_CREATED"
    assert [change.kind for change in replan.changes] == [ChangeKind.NOOP, ChangeKind.NOOP]
