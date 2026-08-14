"""Commander-backed apply tests for ``workflow-gate.v1``."""

from __future__ import annotations

import json
import sys
import types
from typing import Any

import pytest

import keeper_manifest.providers._commander_mixins.workflow_epm as workflow_epm
from keeper_manifest.core import Change, ChangeKind, build_plan
from keeper_manifest.core.models_workflow_gate import WorkflowGateManifestV1
from keeper_manifest.core.workflow_gate_diff import compute_workflow_gate_diff
from keeper_manifest.providers._commander_mixins.workflow_epm import _WorkflowEpmMixin
from keeper_manifest.providers.mock import MockProvider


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


def test_mock_provider_discover_workflow_gates_returns_empty_dict() -> None:
    provider = MockProvider()

    assert (
        provider.discover_workflow_gates(
            {"schema": "workflow-gate.v1", "name": "empty", "workflows": []}
        )
        == {}
    )


def test_discover_workflow_gates_parses_workflow_json(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = object()
    seen: list[tuple[object, dict[str, Any]]] = []

    class _FakeWorkflowReadCommand:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            seen.append((params_arg, kwargs))
            print(
                json.dumps(
                    {
                        "record_uid": "REC_UID",
                        "parameters": {
                            "approvals_needed": 1,
                            "checkout_needed": False,
                            "start_access_on_approval": False,
                            "require_reason": True,
                            "require_ticket": False,
                            "require_mfa": False,
                            "access_duration": "1d",
                        },
                        "approvers": [
                            {
                                "type": "user",
                                "email": "admin@example.com",
                                "escalation": False,
                            }
                        ],
                    }
                )
            )

    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.workflow.config_commands",
        types.SimpleNamespace(WorkflowReadCommand=_FakeWorkflowReadCommand),
    )
    monkeypatch.setattr(workflow_epm, "_ensure_keepercommander_version_for_apply", lambda: None)

    provider = _Provider(params)

    live = provider.discover_workflow_gates(
        {
            "schema": "workflow-gate.v1",
            "name": "workflow-gate",
            "workflows": [
                {
                    "name": "prod-access",
                    "trigger": {"pam_configuration_uid_ref": "REC_UID"},
                    "steps": [],
                }
            ],
        }
    )

    assert seen == [(params, {"record": "REC_UID", "format": "json"})]
    assert live == {
        "REC_UID": {
            "record_uid": "REC_UID",
            "parameters": {
                "approvals_needed": 1,
                "checkout_needed": False,
                "start_access_on_approval": False,
                "require_reason": True,
                "require_ticket": False,
                "require_mfa": False,
                "access_duration": "1d",
            },
            "approvers": [{"type": "user", "email": "admin@example.com", "escalation": False}],
        }
    }


def test_workflow_gate_diff_noops_when_live_readback_matches() -> None:
    manifest = WorkflowGateManifestV1.model_validate(
        {
            "schema": "workflow-gate.v1",
            "name": "workflow-gate",
            "workflows": [
                {
                    "name": "prod-access",
                    "trigger": {
                        "pam_configuration_uid_ref": "REC_UID",
                        "require_justification": True,
                        "max_session_minutes": 60,
                    },
                    "steps": [
                        {
                            "name": "security",
                            "approvers": [{"email": "lead@example.com"}],
                        }
                    ],
                }
            ],
        }
    )

    assert (
        compute_workflow_gate_diff(
            manifest,
            {
                "REC_UID": {
                    "record_uid": "REC_UID",
                    "parameters": {
                        "approvals_needed": 1,
                        "require_reason": True,
                        "access_duration": "60m",
                    },
                    "approvers": [{"email": "lead@example.com"}],
                }
            },
        )
        == []
    )


def test_workflow_gate_diff_updates_when_live_readback_drifts() -> None:
    manifest = WorkflowGateManifestV1.model_validate(
        {
            "schema": "workflow-gate.v1",
            "name": "workflow-gate",
            "workflows": [
                {
                    "name": "prod-access",
                    "trigger": {
                        "pam_configuration_uid_ref": "REC_UID",
                        "require_justification": True,
                        "max_session_minutes": 60,
                    },
                    "steps": [],
                }
            ],
        }
    )

    changes = compute_workflow_gate_diff(
        manifest,
        {
            "REC_UID": {
                "record_uid": "REC_UID",
                "parameters": {
                    "approvals_needed": 0,
                    "require_reason": False,
                    "access_duration": "60m",
                },
                "approvers": [],
            }
        },
    )

    assert [change.kind for change in changes] == [ChangeKind.UPDATE]
    assert changes[0].keeper_uid == "REC_UID"
