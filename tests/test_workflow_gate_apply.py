"""Commander-backed apply tests for ``workflow-gate.v1``."""

from __future__ import annotations

import sys
import types
from typing import Any

import pytest

import keeper_manifest.providers._commander_mixins.workflow_epm as workflow_epm
from keeper_manifest.core import Change, ChangeKind, build_plan
from keeper_manifest.providers._commander_mixins.workflow_epm import _WorkflowEpmMixin


class _Provider(_WorkflowEpmMixin):
    def __init__(self, params: object | None = None) -> None:
        self._manifest_source: dict[str, Any] = {}
        self._params = params or object()

    def _get_keeper_params(self) -> object:
        return self._params

    def _with_keeper_session_refresh(self, fn: Any, *args: Any, **kwargs: Any) -> Any:
        return fn(*args, **kwargs)


def test_apply_workflow_gate_plan_dispatches_workflow_create_kwargs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = object()
    seen: list[tuple[object, dict[str, Any]]] = []

    class _FakeWorkflowCreateCommand:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            seen.append((params_arg, kwargs))

    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.workflow.config_commands",
        types.SimpleNamespace(WorkflowCreateCommand=_FakeWorkflowCreateCommand),
    )
    monkeypatch.setattr(workflow_epm, "_ensure_keepercommander_version_for_apply", lambda: None)

    provider = _Provider(params)
    plan = build_plan(
        "workflow-gate",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="wf.prod",
                resource_type="workflow_gate",
                title="prod-access",
                after={
                    "name": "prod-access",
                    "trigger": {
                        "pam_config_uid_ref": "REC_UID",
                        "require_justification": True,
                        "max_session_minutes": 60,
                    },
                    "steps": [
                        {
                            "name": "security",
                            "approval_type": "all_approvers",
                            "approvers": [
                                {"email": "lead@example.com"},
                                {"email": "sec@example.com"},
                            ],
                        }
                    ],
                },
            )
        ],
        ["wf.prod"],
    )

    outcomes = provider.apply_workflow_gate_plan(plan)

    assert outcomes[0].action == "create"
    assert outcomes[0].keeper_uid == "REC_UID"
    assert seen == [
        (
            params,
            {
                "record": "REC_UID",
                "approvals_needed": 2,
                "approver": ["lead@example.com", "sec@example.com"],
                "require_reason": True,
                "duration": "60m",
            },
        )
    ]


def test_apply_workflow_gate_plan_dry_run_returns_would_apply() -> None:
    provider = _Provider()
    plan = build_plan(
        "workflow-gate",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="wf.break-glass",
                resource_type="workflow_gate",
                title="break-glass",
                after={
                    "trigger": {
                        "pam_config_uid_ref": "REC_UID",
                        "require_justification": True,
                        "max_session_minutes": 30,
                    },
                    "steps": [],
                },
            )
        ],
        ["wf.break-glass"],
    )

    outcomes = provider.apply_workflow_gate_plan(plan, dry_run=True)

    assert outcomes[0].action == "would_apply"
    assert outcomes[0].keeper_uid == "REC_UID"
    assert outcomes[0].details == {
        "dry_run": True,
        "would": "create",
        "kwargs": {
            "record": "REC_UID",
            "approvals_needed": 0,
            "require_reason": True,
            "duration": "30m",
        },
    }
