"""Commander-backed apply tests for ``keeper-workflow.v1`` approvers."""

from __future__ import annotations

import importlib
import json
import sys
import types
from typing import Any

import pytest
from click.testing import CliRunner

import keeper_manifest.providers._commander_mixins.workflow_epm as workflow_epm
from keeper_manifest.core import Change, ChangeKind, build_plan
from keeper_manifest.core.models_workflow import (
    WorkflowApprover,
    WorkflowConfig,
    WorkflowManifestV1,
)
from keeper_manifest.core.workflow_diff import compute_workflow_diff
from keeper_manifest.providers._commander_mixins.workflow_epm import _WorkflowEpmMixin
from keeper_manifest.providers.mock import MockProvider

cli_main = importlib.import_module("keeper_manifest.cli.main")


class _Provider(_WorkflowEpmMixin):
    def __init__(
        self,
        params: object | None = None,
        manifest_source: dict[str, Any] | None = None,
    ) -> None:
        self._manifest_source: dict[str, Any] = manifest_source or {}
        self._params = params or types.SimpleNamespace()

    def _get_keeper_params(self) -> object:
        return self._params

    def _with_keeper_session_refresh(self, fn: Any, *args: Any, **kwargs: Any) -> Any:
        return fn(*args, **kwargs)


def _workflow_change(*, keeper_uid: str = "WF_RECORD_UID") -> Change:
    return Change(
        kind=ChangeKind.NOOP,
        uid_ref="wf.prod",
        resource_type="workflow_config",
        title="prod-access",
        keeper_uid=keeper_uid,
        after={"record_uid_ref": keeper_uid},
    )


def _workflow_config_change(
    kind: ChangeKind,
    *,
    before: dict[str, Any] | None = None,
    after: dict[str, Any] | None = None,
    keeper_uid: str | None = None,
) -> Change:
    return Change(
        kind=kind,
        uid_ref="wf.prod",
        resource_type="workflow_config",
        title="prod-access",
        keeper_uid=keeper_uid,
        before=before or {},
        after=after or {},
    )


def _approver_change(kind: ChangeKind) -> Change:
    return Change(
        kind=kind,
        uid_ref="ap.lead",
        resource_type="workflow_approver",
        title="Security Lead",
        after={
            "workflow_uid_ref": "wf.prod",
            "uid_ref": "ap.lead",
            "name": "Security Lead",
            "email": "lead@example.com",
        },
    )


def test_workflow_approver_added_after_create(monkeypatch: pytest.MonkeyPatch) -> None:
    params = types.SimpleNamespace()
    calls: list[tuple[str, object, dict[str, Any]]] = []

    class _FakeWorkflowCreateCommand:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            calls.append(("create", params_arg, kwargs))

    class _FakeWorkflowAddApproversCommand:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            calls.append(("add", params_arg, kwargs))

    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.workflow.config_commands",
        types.SimpleNamespace(
            WorkflowCreateCommand=_FakeWorkflowCreateCommand,
            WorkflowAddApproversCommand=_FakeWorkflowAddApproversCommand,
        ),
    )
    monkeypatch.setattr(workflow_epm, "_ensure_keepercommander_version_for_apply", lambda: None)

    outcomes = _Provider(params).apply_workflow_plan(
        build_plan(
            "workflow",
            [
                _workflow_config_change(
                    ChangeKind.CREATE,
                    after={
                        "record_uid_ref": "WF_RECORD_UID",
                        "approvers": ["lead@example.com"],
                    },
                )
            ],
            ["wf.prod"],
        )
    )

    assert [outcome.action for outcome in outcomes] == ["create", "update"]
    assert [call[0] for call in calls] == ["create", "add"]
    assert calls[1] == (
        "add",
        params,
        {"record": "WF_RECORD_UID", "user": ["lead@example.com"]},
    )


def test_workflow_approver_removed_on_update(monkeypatch: pytest.MonkeyPatch) -> None:
    params = types.SimpleNamespace()
    calls: list[tuple[str, object, dict[str, Any]]] = []

    class _FakeWorkflowUpdateCommand:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            calls.append(("update", params_arg, kwargs))

    class _FakeWorkflowDeleteApproversCommand:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            calls.append(("delete", params_arg, kwargs))

    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.workflow.config_commands",
        types.SimpleNamespace(
            WorkflowUpdateCommand=_FakeWorkflowUpdateCommand,
            WorkflowDeleteApproversCommand=_FakeWorkflowDeleteApproversCommand,
        ),
    )
    monkeypatch.setattr(workflow_epm, "_ensure_keepercommander_version_for_apply", lambda: None)

    outcomes = _Provider(params).apply_workflow_plan(
        build_plan(
            "workflow",
            [
                _workflow_config_change(
                    ChangeKind.UPDATE,
                    before={
                        "record_uid_ref": "WF_RECORD_UID",
                        "approvers": ["old@example.com", "lead@example.com"],
                    },
                    after={
                        "record_uid_ref": "WF_RECORD_UID",
                        "approvers": ["lead@example.com"],
                    },
                )
            ],
            ["wf.prod"],
        )
    )

    assert [outcome.action for outcome in outcomes] == ["update", "update"]
    assert [call[0] for call in calls] == ["update", "delete"]
    assert calls[1] == (
        "delete",
        params,
        {"record": "WF_RECORD_UID", "user": ["old@example.com"]},
    )


def test_workflow_approver_add_idempotent(monkeypatch: pytest.MonkeyPatch) -> None:
    params = types.SimpleNamespace()
    calls: list[str] = []

    class _FakeWorkflowUpdateCommand:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            calls.append("update")

    class _FakeWorkflowAddApproversCommand:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            calls.append("add")
            raise RuntimeError("approver already exists")

    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.workflow.config_commands",
        types.SimpleNamespace(
            WorkflowUpdateCommand=_FakeWorkflowUpdateCommand,
            WorkflowAddApproversCommand=_FakeWorkflowAddApproversCommand,
        ),
    )
    monkeypatch.setattr(workflow_epm, "_ensure_keepercommander_version_for_apply", lambda: None)

    outcomes = _Provider(params).apply_workflow_plan(
        build_plan(
            "workflow",
            [
                _workflow_config_change(
                    ChangeKind.UPDATE,
                    before={"record_uid_ref": "WF_RECORD_UID", "approvers": []},
                    after={
                        "record_uid_ref": "WF_RECORD_UID",
                        "approvers": ["lead@example.com"],
                    },
                )
            ],
            ["wf.prod"],
        )
    )

    assert calls == ["update", "add"]
    assert outcomes[1].details["idempotent"] is True


def test_workflow_approver_fails_cleanly_when_uid_unresolvable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []

    class _FakeWorkflowUpdateCommand:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            calls.append("update")

    class _FakeWorkflowAddApproversCommand:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            calls.append("add")

    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.workflow.config_commands",
        types.SimpleNamespace(
            WorkflowUpdateCommand=_FakeWorkflowUpdateCommand,
            WorkflowAddApproversCommand=_FakeWorkflowAddApproversCommand,
        ),
    )
    monkeypatch.setattr(workflow_epm, "_ensure_keepercommander_version_for_apply", lambda: None)

    outcomes = _Provider().apply_workflow_plan(
        build_plan(
            "workflow",
            [
                _workflow_config_change(
                    ChangeKind.UPDATE,
                    before={"approvers": []},
                    after={"approvers": ["lead@example.com"]},
                )
            ],
            ["wf.prod"],
        )
    )

    assert calls == ["update"]
    assert [outcome.action for outcome in outcomes] == ["update", "conflict"]
    assert outcomes[1].details["reason"] == (
        "keeper-workflow.v1 approver post-pass requires a resolved workflow UID"
    )


def test_workflow_approver_add_calls_WorkflowAddApproversCommand(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = types.SimpleNamespace()
    seen: list[tuple[object, dict[str, Any]]] = []

    class _FakeWorkflowAddApproversCommand:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            seen.append((params_arg, kwargs))

    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.workflow.config_commands",
        types.SimpleNamespace(WorkflowAddApproversCommand=_FakeWorkflowAddApproversCommand),
    )
    monkeypatch.setattr(workflow_epm, "_ensure_keepercommander_version_for_apply", lambda: None)

    outcomes = _Provider(params).apply_workflow_plan(
        build_plan(
            "workflow",
            [_approver_change(ChangeKind.CREATE), _workflow_change()],
            ["ap.lead", "wf.prod"],
        )
    )

    assert [outcome.action for outcome in outcomes] == ["create", "noop"]
    assert seen == [
        (
            params,
            {"record": "WF_RECORD_UID", "user": ["lead@example.com"]},
        )
    ]


def test_workflow_approver_delete_calls_WorkflowDeleteApproversCommand(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = types.SimpleNamespace()
    seen: list[tuple[object, dict[str, Any]]] = []

    class _FakeWorkflowDeleteApproversCommand:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            seen.append((params_arg, kwargs))

    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.workflow.config_commands",
        types.SimpleNamespace(WorkflowDeleteApproversCommand=_FakeWorkflowDeleteApproversCommand),
    )
    monkeypatch.setattr(workflow_epm, "_ensure_keepercommander_version_for_apply", lambda: None)

    outcomes = _Provider(params).apply_workflow_plan(
        build_plan(
            "workflow",
            [_approver_change(ChangeKind.DELETE), _workflow_change()],
            ["ap.lead", "wf.prod"],
        )
    )

    assert [outcome.action for outcome in outcomes] == ["delete", "noop"]
    assert seen == [
        (
            params,
            {"record": "WF_RECORD_UID", "user": ["lead@example.com"]},
        )
    ]


def test_workflow_approver_noop_when_parent_uid_missing() -> None:
    outcomes = _Provider().apply_workflow_plan(
        build_plan(
            "workflow",
            [_approver_change(ChangeKind.CREATE)],
            ["ap.lead"],
        )
    )

    assert outcomes[0].action == "noop"
    assert outcomes[0].details == {
        "reason": (
            "workflow_approver: parent workflow_config keeper_uid not resolved; "
            "apply the workflow_config first"
        )
    }


def test_workflow_approver_dry_run() -> None:
    outcomes = _Provider().apply_workflow_plan(
        build_plan(
            "workflow",
            [_approver_change(ChangeKind.CREATE), _workflow_change()],
            ["ap.lead", "wf.prod"],
        ),
        dry_run=True,
    )

    assert outcomes[0].action == "would_apply"
    assert outcomes[0].keeper_uid == "WF_RECORD_UID"
    assert outcomes[0].details == {
        "dry_run": True,
        "would": "create",
        "kwargs": {"record": "WF_RECORD_UID", "user": ["lead@example.com"]},
    }


def test_workflow_diff_injects_parent_workflow_uid_ref() -> None:
    manifest = WorkflowManifestV1(
        workflows=[
            WorkflowConfig(
                uid_ref="wf.prod",
                name="prod-access",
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

    changes = compute_workflow_diff(manifest)

    approver = next(change for change in changes if change.resource_type == "workflow_approver")
    assert approver.after["workflow_uid_ref"] == "wf.prod"


def test_workflow_diff_noops_when_live_readback_matches() -> None:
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

    changes = compute_workflow_diff(
        manifest,
        {
            "REC_UID": {
                "record_uid": "REC_UID",
                "parameters": {"approvals_needed": 1},
                "approvers": [{"email": "lead@example.com"}],
            }
        },
    )

    assert [(change.resource_type, change.kind) for change in changes] == [
        ("workflow_approver", ChangeKind.NOOP),
        ("workflow_config", ChangeKind.NOOP),
    ]
    assert all(change.keeper_uid == "REC_UID" for change in changes)


def test_workflow_diff_updates_when_live_readback_drifts() -> None:
    manifest = WorkflowManifestV1(
        workflows=[
            WorkflowConfig(
                uid_ref="wf.prod",
                name="prod-access",
                resource_uid_ref="REC_UID",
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

    changes = compute_workflow_diff(
        manifest,
        {
            "REC_UID": {
                "record_uid": "REC_UID",
                "parameters": {"approvals_needed": 0},
                "approvers": [],
            }
        },
    )

    assert [(change.resource_type, change.kind) for change in changes] == [
        ("workflow_approver", ChangeKind.CREATE),
        ("workflow_config", ChangeKind.UPDATE),
    ]
    update = changes[1]
    assert update.keeper_uid == "REC_UID"
    assert update.before["parameters"]["approvals_needed"] == 0


def test_discover_workflows_parses_workflow_json(monkeypatch: pytest.MonkeyPatch) -> None:
    params = types.SimpleNamespace()
    seen: list[tuple[object, dict[str, Any]]] = []

    class _FakeWorkflowReadCommand:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            seen.append((params_arg, kwargs))
            print(
                json.dumps(
                    {
                        "record_uid": "REC_UID",
                        "parameters": {"approvals_needed": 1},
                        "approvers": [{"email": "lead@example.com"}],
                    }
                )
            )

    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.workflow.config_commands",
        types.SimpleNamespace(WorkflowReadCommand=_FakeWorkflowReadCommand),
    )
    monkeypatch.setattr(workflow_epm, "_ensure_keepercommander_version_for_apply", lambda: None)

    live = _Provider(params).discover_workflows(
        {
            "schema": "keeper-workflow.v1",
            "workflows": [
                {
                    "uid_ref": "wf.prod",
                    "name": "prod-access",
                    "resource_uid_ref": "keeper-vault:records:REC_UID",
                }
            ],
        }
    )

    assert seen == [(params, {"record": "REC_UID", "format": "json"})]
    assert live == {
        "REC_UID": {
            "record_uid": "REC_UID",
            "parameters": {"approvals_needed": 1},
            "approvers": [{"email": "lead@example.com"}],
        }
    }


def test_cli_plan_uses_workflow_readback_for_clean_plan(
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "workflow.yaml"
    path.write_text(
        """
schema: keeper-workflow.v1
approvers:
  - uid_ref: ap.lead
    name: Security Lead
    email: lead@example.com
workflows:
  - uid_ref: wf.prod
    name: prod-access
    resource_uid_ref: keeper-vault:records:REC_UID
    approver_uid_refs:
      - keeper-workflow:approvers:ap.lead
""",
        encoding="utf-8",
    )

    class _FakeCommanderProvider:
        def __init__(self, *, folder_uid: str | None, manifest_source: dict[str, Any]) -> None:
            self.manifest_source = manifest_source

        def discover_workflows(self, manifest: Any) -> dict[str, Any]:
            assert manifest.workflow_schema == "keeper-workflow.v1"
            assert self.manifest_source["schema"] == "keeper-workflow.v1"
            return {
                "REC_UID": {
                    "record_uid": "REC_UID",
                    "parameters": {"approvals_needed": 1},
                    "approvers": [{"email": "lead@example.com"}],
                }
            }

        def unsupported_capabilities(self, _manifest: Any) -> list[str]:
            return []

    monkeypatch.setattr(cli_main, "CommanderCliProvider", _FakeCommanderProvider)

    result = CliRunner().invoke(
        cli_main.main,
        ["--provider", "commander", "plan", str(path), "--json"],
        catch_exceptions=False,
    )

    assert result.exit_code == 0, result.output
    doc = json.loads(result.output)
    assert doc["summary"]["create"] == 0
    assert doc["summary"]["update"] == 0
    assert doc["summary"]["noop"] == 2


def test_mock_provider_workflow_replan_noops_after_apply() -> None:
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
    provider = MockProvider("keeper-workflow")

    create_changes = compute_workflow_diff(manifest, provider.discover_workflows(manifest))
    provider.apply_workflow_plan(
        build_plan(
            "keeper-workflow",
            create_changes,
            [change.uid_ref or "" for change in create_changes],
        )
    )

    replan = compute_workflow_diff(manifest, provider.discover_workflows(manifest))

    assert [(change.resource_type, change.kind) for change in replan] == [
        ("workflow_approver", ChangeKind.NOOP),
        ("workflow_config", ChangeKind.NOOP),
    ]
