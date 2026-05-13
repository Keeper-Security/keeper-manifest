"""Commander-backed apply tests for ``keeper-workflow.v1`` approvers."""

from __future__ import annotations

import sys
import types
from typing import Any

import pytest

import keeper_manifest.providers._commander_mixins.workflow_epm as workflow_epm
from keeper_manifest.core import Change, ChangeKind, build_plan
from keeper_manifest.core.models_workflow import (
    WorkflowApprover,
    WorkflowConfig,
    WorkflowManifestV1,
)
from keeper_manifest.core.workflow_diff import compute_workflow_diff
from keeper_manifest.providers._commander_mixins.workflow_epm import _WorkflowEpmMixin


class _Provider(_WorkflowEpmMixin):
    def __init__(self, params: object | None = None) -> None:
        self._manifest_source: dict[str, Any] = {}
        self._params = params or object()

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


def test_workflow_approver_add_calls_WorkflowAddApproversCommand(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = object()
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
    params = object()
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
