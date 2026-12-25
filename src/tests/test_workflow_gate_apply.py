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
    rec_uid = "REC_UID_AAAAAAAAAAAAAA"
    params = types.SimpleNamespace(
        record_cache={rec_uid: {"record_uid": rec_uid}},
        record_owner_cache={rec_uid: types.SimpleNamespace(owner=True)},
    )
    seen: list[tuple[object, dict[str, Any]]] = []

    class _FakeWorkflowCreateCommand:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            seen.append((params_arg, kwargs))

    class _FakeWorkflowReadCommand:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            assert params_arg is params
            assert kwargs == {"record": rec_uid, "format": "json"}
            print(
                json.dumps(
                    {
                        "record_uid": rec_uid,
                        "parameters": {
                            "approvals_needed": 2,
                            "require_reason": True,
                            "access_duration": "60m",
                        },
                        "approvers": [
                            {"type": "user", "email": "lead@example.com", "escalation": False},
                            {"type": "user", "email": "sec@example.com", "escalation": False},
                        ],
                    }
                )
            )

    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.workflow.config_commands",
        types.SimpleNamespace(
            WorkflowCreateCommand=_FakeWorkflowCreateCommand,
            WorkflowReadCommand=_FakeWorkflowReadCommand,
        ),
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
                        "pam_config_uid_ref": rec_uid,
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
    assert outcomes[0].keeper_uid == rec_uid
    assert seen == [
        (
            params,
            {
                "record": rec_uid,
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


def test_c1d_03_workflow_gate_passive_fields_and_multistep_refused_and_empty_approver_drift_detected() -> (
    None
):
    from pydantic import ValidationError

    from keeper_manifest.core.errors import CapabilityError, SchemaError
    from keeper_manifest.core.schema import validate_manifest

    valid_doc: dict[str, Any] = {
        "schema": "workflow-gate.v1",
        "name": "wg",
        "workflows": [
            {
                "uid_ref": "wg.one",
                "name": "Gate One",
                "trigger": {"pam_configuration_uid_ref": "REC_UID"},
                "steps": [
                    {
                        "name": "security",
                        "approval_type": "all_approvers",
                        "approvers": [{"email": "sec@example.com"}],
                    }
                ],
            }
        ],
    }
    validate_manifest(valid_doc)
    WorkflowGateManifestV1.model_validate(valid_doc)

    # 1. Schema + typed model fail closed on timeout_minutes, auto_deny_on_timeout, notify, fallback_email, and multi-step.
    schema_and_model_bad_docs: list[dict[str, Any]] = [
        {
            **valid_doc,
            "workflows": [
                {
                    **valid_doc["workflows"][0],
                    "steps": [
                        {
                            "name": "security",
                            "approvers": [{"email": "sec@example.com"}],
                            "timeout_minutes": 30,
                        }
                    ],
                }
            ],
        },
        {
            **valid_doc,
            "workflows": [
                {
                    **valid_doc["workflows"][0],
                    "steps": [
                        {
                            "name": "security",
                            "approvers": [{"email": "sec@example.com"}],
                            "auto_deny_on_timeout": True,
                        }
                    ],
                }
            ],
        },
        {
            **valid_doc,
            "workflows": [
                {
                    **valid_doc["workflows"][0],
                    "steps": [
                        {
                            "name": "security",
                            "approvers": [{"email": "sec@example.com", "notify": "both"}],
                        }
                    ],
                }
            ],
        },
        {
            **valid_doc,
            "workflows": [
                {
                    **valid_doc["workflows"][0],
                    "steps": [
                        {
                            "name": "security",
                            "approvers": [
                                {
                                    "email": "sec@example.com",
                                    "fallback_email": "cto@example.com",
                                }
                            ],
                        }
                    ],
                }
            ],
        },
        {
            **valid_doc,
            "workflows": [
                {
                    **valid_doc["workflows"][0],
                    "steps": [
                        {"name": "lead", "approvers": [{"email": "lead@example.com"}]},
                        {"name": "security", "approvers": [{"email": "sec@example.com"}]},
                    ],
                }
            ],
        },
    ]
    for bad_doc in schema_and_model_bad_docs:
        with pytest.raises(SchemaError):
            validate_manifest(bad_doc)
        with pytest.raises(ValidationError):
            WorkflowGateManifestV1.model_validate(bad_doc)

    # Non-auto step with empty approvers fails closed in typed model (and load_declarative_manifest_document).
    with pytest.raises(ValidationError):
        WorkflowGateManifestV1.model_validate(
            {
                **valid_doc,
                "workflows": [
                    {
                        **valid_doc["workflows"][0],
                        "steps": [
                            {"name": "empty-step", "approval_type": "any_approver", "approvers": []}
                        ],
                    }
                ],
            }
        )

    # 2. Adapter fails closed on raw payloads carrying unsupported step/approver settings or multi-step gates.
    provider = _Provider()
    for bad_steps in (
        [{"name": "security", "approvers": [{"email": "sec@example.com"}], "timeout_minutes": 5}],
        [
            {
                "name": "security",
                "approvers": [{"email": "sec@example.com"}],
                "auto_deny_on_timeout": True,
            }
        ],
        [{"name": "security", "approvers": [{"email": "sec@example.com", "notify": "push"}]}],
        [
            {
                "name": "security",
                "approvers": [{"email": "sec@example.com", "fallback_email": "cto@example.com"}],
            }
        ],
        [
            {"name": "lead", "approvers": [{"email": "lead@example.com"}]},
            {"name": "security", "approvers": [{"email": "sec@example.com"}]},
        ],
        [{"name": "empty-step", "approval_type": "any_approver", "approvers": []}],
    ):
        bad_plan = build_plan(
            "workflow-gate",
            [
                Change(
                    kind=ChangeKind.CREATE,
                    uid_ref="wg.bad",
                    resource_type="workflow_gate",
                    title="bad-gate",
                    after={
                        "name": "bad-gate",
                        "trigger": {"pam_configuration_uid_ref": "REC_UID"},
                        "steps": bad_steps,
                    },
                )
            ],
            ["wg.bad"],
        )
        with pytest.raises(CapabilityError):
            provider.apply_workflow_gate_plan(bad_plan, dry_run=True)

    # 3. Desired steps=[] (0 approvers) vs live approvers=['stale@example.com'] produces UPDATE even when parameters match!
    break_glass_manifest = WorkflowGateManifestV1.model_validate(
        {
            "schema": "workflow-gate.v1",
            "name": "workflow-gate",
            "workflows": [
                {
                    "name": "break-glass",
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
    stale_approver_changes = compute_workflow_gate_diff(
        break_glass_manifest,
        {
            "REC_UID": {
                "record_uid": "REC_UID",
                "parameters": {
                    "approvals_needed": 0,
                    "require_reason": True,
                    "access_duration": "60m",
                },
                "approvers": [{"email": "stale@example.com"}],
            }
        },
    )
    assert [c.kind for c in stale_approver_changes] == [ChangeKind.UPDATE]
    assert stale_approver_changes[0].keeper_uid == "REC_UID"


def _install_pinned_workflow_router_harness(
    monkeypatch: pytest.MonkeyPatch,
    initial_configs: dict[str, tuple[dict[str, Any], list[str]]] | None = None,
) -> tuple[_Provider, dict[str, Any], list[tuple[str, str, Any]]]:
    """Install synthetic router/auth seams underneath real pinned Commander workflow commands."""
    import time

    from keepercommander import utils, vault
    from keepercommander.commands.workflow import config_commands
    from keepercommander.commands.workflow.helpers import (
        ProtobufRefBuilder,
        RecordResolver,
        WorkflowFormatter,
    )
    from keepercommander.proto import workflow_pb2

    monkeypatch.setattr(workflow_epm, "_ensure_keepercommander_version_for_apply", lambda: None)

    store: dict[str, Any] = {}
    router_calls: list[tuple[str, str, Any]] = []

    for rec_uid, (param_spec, emails) in (initial_configs or {}).items():
        cfg = workflow_pb2.WorkflowConfig()
        cfg.parameters.resource.CopyFrom(
            ProtobufRefBuilder.record_ref(utils.base64_url_decode(rec_uid), f"PAM-{rec_uid}")
        )
        cfg.parameters.approvalsNeeded = int(param_spec.get("approvals_needed", 1))
        cfg.parameters.checkoutNeeded = bool(param_spec.get("checkout_needed", False))
        cfg.parameters.startAccessOnApproval = bool(
            param_spec.get("start_access_on_approval", False)
        )
        cfg.parameters.requireReason = bool(param_spec.get("require_reason", False))
        cfg.parameters.requireTicket = bool(param_spec.get("require_ticket", False))
        cfg.parameters.requireMFA = bool(param_spec.get("require_mfa", False))
        cfg.parameters.accessLength = WorkflowFormatter.parse_duration(
            str(param_spec.get("access_duration", "60m"))
        )
        for email in emails:
            ap = workflow_pb2.WorkflowApprover()
            ap.user = email
            ap.escalation = False
            cfg.approvers.append(ap)
        store[rec_uid] = cfg

    def _fake_resolve(_params: object, record_input: str, allow_missing: bool = False) -> Any:
        if not record_input:
            if allow_missing:
                return None, None
            raise ValueError("missing record")
        rec = vault.TypedRecord()
        rec.record_uid = record_input
        rec.title = f"PAM-{record_input}"
        rec.type_name = "pamDatabase"
        return record_input, rec

    monkeypatch.setattr(RecordResolver, "resolve", staticmethod(_fake_resolve))
    monkeypatch.setattr(
        RecordResolver,
        "get_uid_bytes",
        staticmethod(lambda _params, uid: utils.base64_url_decode(uid)),
    )

    def _fake_router(
        _params: object,
        endpoint: str,
        rq_proto: Any = None,
        rs_type: Any = None,
    ) -> Any:
        _ = rs_type
        if endpoint == "read_workflow_config":
            rec_uid = utils.base64_url_encode(rq_proto.value)
            router_calls.append((endpoint, rec_uid, None))
            existing = store.get(rec_uid)
            if existing is None:
                return None
            copy_cfg = workflow_pb2.WorkflowConfig()
            copy_cfg.CopyFrom(existing)
            return copy_cfg
        if endpoint == "create_workflow_config":
            rec_uid = utils.base64_url_encode(rq_proto.resource.value)
            router_calls.append((endpoint, rec_uid, int(rq_proto.approvalsNeeded)))
            cfg = workflow_pb2.WorkflowConfig()
            cfg.parameters.CopyFrom(rq_proto)
            store[rec_uid] = cfg
            return None
        if endpoint == "update_workflow_config":
            rec_uid = utils.base64_url_encode(rq_proto.resource.value)
            router_calls.append(
                (
                    endpoint,
                    rec_uid,
                    {
                        "approvals_needed": int(rq_proto.approvalsNeeded),
                        "require_reason": bool(rq_proto.requireReason),
                        "access_length": int(rq_proto.accessLength),
                    },
                )
            )
            cfg = store[rec_uid]
            cfg.parameters.CopyFrom(rq_proto)
            return None
        if endpoint == "add_workflow_approvers":
            rec_uid = utils.base64_url_encode(rq_proto.parameters.resource.value)
            added = [a.user for a in rq_proto.approvers]
            router_calls.append((endpoint, rec_uid, list(added)))
            cfg = store[rec_uid]
            existing_lower = {a.user.lower() for a in cfg.approvers}
            for ap in rq_proto.approvers:
                if ap.user.lower() not in existing_lower:
                    new_ap = workflow_pb2.WorkflowApprover()
                    new_ap.CopyFrom(ap)
                    cfg.approvers.append(new_ap)
                    existing_lower.add(ap.user.lower())
            return None
        if endpoint == "delete_workflow_approvers":
            rec_uid = utils.base64_url_encode(rq_proto.parameters.resource.value)
            removed = [a.user for a in rq_proto.approvers]
            router_calls.append((endpoint, rec_uid, list(removed)))
            remove_lower = {u.lower() for u in removed}
            cfg = store[rec_uid]
            kept = [a for a in cfg.approvers if a.user.lower() not in remove_lower]
            del cfg.approvers[:]
            for ap in kept:
                cfg.approvers.append(ap)
            return None
        raise AssertionError(f"Unexpected router endpoint: {endpoint}")

    monkeypatch.setattr(config_commands, "_post_request_to_router", _fake_router)
    owned_uids = set(store) | {"REC_UID_AAAAAAAAAAAAAA", "REC_NEW_AAAAAAAAAAAAAA"}
    params = types.SimpleNamespace(
        enforcements={"booleans": [{"key": "allow_configure_workflow_settings", "value": True}]},
        _workflow_enforcement_refreshed_at=time.monotonic(),
        record_cache={u: {"record_uid": u} for u in owned_uids},
        record_owner_cache={u: types.SimpleNamespace(owner=True) for u in owned_uids},
    )
    provider = _Provider(params)
    return provider, store, router_calls


def test_c1d_r2_01_subset_approver_removal_updates_real_pinned_membership_and_rediffs_noop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rec_uid = "REC_UID_AAAAAAAAAAAAAA"
    provider, store, router_calls = _install_pinned_workflow_router_harness(
        monkeypatch,
        {
            rec_uid: (
                {"approvals_needed": 1, "require_reason": True, "access_duration": "60m"},
                ["sec@example.com", "stale@example.com"],
            )
        },
    )
    doc: dict[str, Any] = {
        "schema": "workflow-gate.v1",
        "name": "workflow-gate",
        "workflows": [
            {
                "uid_ref": "wg.one",
                "name": "SecurityGate",
                "trigger": {
                    "pam_configuration_uid_ref": rec_uid,
                    "require_justification": True,
                    "max_session_minutes": 60,
                },
                "steps": [
                    {
                        "name": "security",
                        "approval_type": "any_approver",
                        "approvers": [{"email": "sec@example.com"}],
                    }
                ],
            }
        ],
    }
    provider._manifest_source = doc
    manifest = WorkflowGateManifestV1.model_validate(doc)

    live_before = provider.discover_workflow_gates(doc)
    changes = compute_workflow_gate_diff(manifest, live_before)
    assert [c.kind for c in changes] == [ChangeKind.UPDATE]

    router_calls.clear()
    plan = build_plan("workflow-gate", changes, [c.uid_ref or "" for c in changes])
    dry_outcomes = provider.apply_workflow_gate_plan(plan, dry_run=True)
    assert len(dry_outcomes) == 1
    assert dry_outcomes[0].action == "would_apply"
    assert dry_outcomes[0].details["approvers_removed"] == ["stale@example.com"]
    assert router_calls == []

    outcomes = provider.apply_workflow_gate_plan(plan, dry_run=False)
    assert len(outcomes) == 1
    assert outcomes[0].action == "update"
    assert outcomes[0].details["approvers_removed"] == ["stale@example.com"]
    assert [c[0] for c in router_calls] == [
        "read_workflow_config",
        "update_workflow_config",
        "delete_workflow_approvers",
        "read_workflow_config",
    ]
    assert [c for c in router_calls if c[0] != "read_workflow_config"][-1] == (
        "delete_workflow_approvers",
        rec_uid,
        ["stale@example.com"],
    )
    assert [a.user for a in store[rec_uid].approvers] == ["sec@example.com"]

    live_after = provider.discover_workflow_gates(doc)
    assert compute_workflow_gate_diff(manifest, live_after) == []


def test_c1d_r2_01_add_replace_clear_auto_and_same_membership_param_update(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rec_add = "REC_ADD_AAAAAAAAAAAAAA"
    rec_rep = "REC_REP_AAAAAAAAAAAAAA"
    rec_clr = "REC_CLR_AAAAAAAAAAAAAA"
    rec_aut = "REC_AUT_AAAAAAAAAAAAAA"
    rec_prm = "REC_PRM_AAAAAAAAAAAAAA"
    provider, store, router_calls = _install_pinned_workflow_router_harness(
        monkeypatch,
        {
            rec_add: (
                {"approvals_needed": 1, "require_reason": True, "access_duration": "60m"},
                ["sec@example.com"],
            ),
            rec_rep: (
                {"approvals_needed": 1, "require_reason": True, "access_duration": "60m"},
                ["old@example.com"],
            ),
            rec_clr: (
                {"approvals_needed": 1, "require_reason": True, "access_duration": "60m"},
                ["stale1@example.com", "stale2@example.com"],
            ),
            rec_aut: (
                {"approvals_needed": 1, "require_reason": False, "access_duration": "30m"},
                ["stale-auto@example.com"],
            ),
            rec_prm: (
                {"approvals_needed": 1, "require_reason": True, "access_duration": "30m"},
                ["sec@example.com"],
            ),
        },
    )
    doc: dict[str, Any] = {
        "schema": "workflow-gate.v1",
        "name": "workflow-gate",
        "workflows": [
            {
                "uid_ref": "wg.add",
                "name": "AddGate",
                "trigger": {
                    "pam_configuration_uid_ref": rec_add,
                    "require_justification": True,
                    "max_session_minutes": 60,
                },
                "steps": [
                    {
                        "name": "security",
                        "approval_type": "all_approvers",
                        "approvers": [
                            {"email": "sec@example.com"},
                            {"email": "lead@example.com"},
                        ],
                    }
                ],
            },
            {
                "uid_ref": "wg.rep",
                "name": "ReplaceGate",
                "trigger": {
                    "pam_configuration_uid_ref": rec_rep,
                    "require_justification": True,
                    "max_session_minutes": 60,
                },
                "steps": [
                    {
                        "name": "security",
                        "approval_type": "any_approver",
                        "approvers": [{"email": "new@example.com"}],
                    }
                ],
            },
            {
                "uid_ref": "wg.clr",
                "name": "ClearStepsGate",
                "trigger": {
                    "pam_configuration_uid_ref": rec_clr,
                    "require_justification": True,
                    "max_session_minutes": 60,
                },
                "steps": [],
            },
            {
                "uid_ref": "wg.aut",
                "name": "AutoStepGate",
                "trigger": {
                    "pam_configuration_uid_ref": rec_aut,
                    "require_justification": False,
                    "max_session_minutes": 30,
                },
                "steps": [{"name": "auto", "approval_type": "auto", "approvers": []}],
            },
            {
                "uid_ref": "wg.prm",
                "name": "ParamOnlyGate",
                "trigger": {
                    "pam_configuration_uid_ref": rec_prm,
                    "require_justification": True,
                    "max_session_minutes": 60,
                },
                "steps": [
                    {
                        "name": "security",
                        "approval_type": "any_approver",
                        "approvers": [{"email": "sec@example.com"}],
                    }
                ],
            },
        ],
    }
    provider._manifest_source = doc
    manifest = WorkflowGateManifestV1.model_validate(doc)

    live_before = provider.discover_workflow_gates(doc)
    changes = compute_workflow_gate_diff(manifest, live_before)
    assert [c.uid_ref for c in changes] == ["wg.add", "wg.rep", "wg.clr", "wg.aut", "wg.prm"]
    assert all(c.kind is ChangeKind.UPDATE for c in changes)

    router_calls.clear()
    plan = build_plan("workflow-gate", changes, [c.uid_ref or "" for c in changes])
    outcomes = provider.apply_workflow_gate_plan(plan, dry_run=False)
    assert len(outcomes) == 5

    # 1) Addition: adds lead@example.com BEFORE raising approvals_needed to 2; zero deletes.
    add_ops = [c for c in router_calls if c[1] == rec_add]
    assert [c[0] for c in add_ops] == [
        "add_workflow_approvers",
        "read_workflow_config",
        "read_workflow_config",
        "update_workflow_config",
        "read_workflow_config",
    ]
    assert add_ops[0][2] == ["lead@example.com"]
    assert [a.user for a in store[rec_add].approvers] == ["sec@example.com", "lead@example.com"]
    assert store[rec_add].parameters.approvalsNeeded == 2

    # 2) Replacement: adds new@example.com BEFORE deleting old@example.com.
    rep_ops = [c for c in router_calls if c[1] == rec_rep]
    assert [c[0] for c in rep_ops] == [
        "add_workflow_approvers",
        "read_workflow_config",
        "read_workflow_config",
        "update_workflow_config",
        "delete_workflow_approvers",
        "read_workflow_config",
    ]
    rep_mutations = [c for c in rep_ops if c[0] != "read_workflow_config"]
    assert rep_mutations[0][2] == ["new@example.com"]
    assert rep_mutations[-1][2] == ["old@example.com"]
    assert [a.user for a in store[rec_rep].approvers] == ["new@example.com"]

    # 3) Clear-all (steps=[]) and 4) auto step (approvers=[]): lowers approvalsNeeded=0 BEFORE deleting approvers.
    clr_ops = [c for c in router_calls if c[1] == rec_clr]
    assert [c[0] for c in clr_ops] == [
        "read_workflow_config",
        "update_workflow_config",
        "read_workflow_config",
        "delete_workflow_approvers",
        "read_workflow_config",
    ]
    assert clr_ops[1][2]["approvals_needed"] == 0
    assert clr_ops[3][2] == ["stale1@example.com", "stale2@example.com"]
    assert list(store[rec_clr].approvers) == []
    assert store[rec_clr].parameters.approvalsNeeded == 0

    aut_ops = [c for c in router_calls if c[1] == rec_aut]
    assert [c[0] for c in aut_ops] == [
        "read_workflow_config",
        "update_workflow_config",
        "read_workflow_config",
        "delete_workflow_approvers",
        "read_workflow_config",
    ]
    assert list(store[rec_aut].approvers) == []
    assert store[rec_aut].parameters.approvalsNeeded == 0

    # 5) Same-membership parameter-only update: ZERO add/delete approver calls!
    prm_ops = [c for c in router_calls if c[1] == rec_prm]
    assert [c[0] for c in prm_ops] == [
        "read_workflow_config",
        "update_workflow_config",
        "read_workflow_config",
    ]
    assert [a.user for a in store[rec_prm].approvers] == ["sec@example.com"]
    assert store[rec_prm].parameters.accessLength == 3_600_000

    # Full post-apply readback through real WorkflowReadCommand produces 0 diff (NOOP)!
    live_after = provider.discover_workflow_gates(doc)
    assert compute_workflow_gate_diff(manifest, live_after) == []


def test_c1d_r2_01_unverified_or_unsupported_membership_never_noops_and_preflight_blocks_first_write(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.core.errors import CapabilityError

    rec_ok = "REC_OK__AAAAAAAAAAAAAA"
    rec_bad = "REC_BAD_AAAAAAAAAAAAAA"
    provider, store, router_calls = _install_pinned_workflow_router_harness(
        monkeypatch,
        {
            rec_ok: (
                {"approvals_needed": 1, "require_reason": True, "access_duration": "30m"},
                ["sec@example.com"],
            ),
            rec_bad: (
                {"approvals_needed": 1, "require_reason": True, "access_duration": "60m"},
                ["sec@example.com"],
            ),
        },
    )

    auto_manifest = WorkflowGateManifestV1.model_validate(
        {
            "schema": "workflow-gate.v1",
            "name": "workflow-gate",
            "workflows": [
                {
                    "uid_ref": "wg.bad",
                    "name": "AutoGate",
                    "trigger": {
                        "pam_configuration_uid_ref": rec_bad,
                        "require_justification": True,
                        "max_session_minutes": 60,
                    },
                    "steps": [],
                }
            ],
        }
    )
    user_manifest = WorkflowGateManifestV1.model_validate(
        {
            "schema": "workflow-gate.v1",
            "name": "workflow-gate",
            "workflows": [
                {
                    "uid_ref": "wg.bad",
                    "name": "UserGate",
                    "trigger": {
                        "pam_configuration_uid_ref": rec_bad,
                        "require_justification": True,
                        "max_session_minutes": 60,
                    },
                    "steps": [
                        {
                            "name": "security",
                            "approval_type": "any_approver",
                            "approvers": [{"email": "sec@example.com"}],
                        }
                    ],
                }
            ],
        }
    )

    unverified_live_states: list[dict[str, Any]] = [
        {
            "record_uid": rec_bad,
            "parameters": {"approvals_needed": 0, "require_reason": True, "access_duration": "60m"},
        },
        {
            "record_uid": rec_bad,
            "parameters": {"approvals_needed": 0, "require_reason": True, "access_duration": "60m"},
            "approvers": None,
        },
        {
            "record_uid": rec_bad,
            "parameters": {"approvals_needed": 1, "require_reason": True, "access_duration": "60m"},
            "approvers": "sec@example.com",
        },
        {
            "record_uid": rec_bad,
            "parameters": {"approvals_needed": 0, "require_reason": True, "access_duration": "60m"},
            "approvers": [{}],
        },
        {
            "record_uid": rec_bad,
            "parameters": {"approvals_needed": 1, "require_reason": True, "access_duration": "60m"},
            "approvers": ["not-an-email"],
        },
        {
            "record_uid": rec_bad,
            "parameters": {"approvals_needed": 1, "require_reason": True, "access_duration": "60m"},
            "approvers": [{"type": "user_id", "user_id": 42, "escalation": False}],
        },
        {
            "record_uid": rec_bad,
            "parameters": {"approvals_needed": 1, "require_reason": True, "access_duration": "60m"},
            "approvers": [{"type": "team", "team_uid": "TEAM_UID_1", "escalation": False}],
        },
        {
            "record_uid": rec_bad,
            "parameters": {"approvals_needed": 1, "require_reason": True, "access_duration": "60m"},
            "approvers": [{"type": "user", "email": "sec@example.com", "escalation": True}],
        },
    ]

    valid_first_change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="wg.ok",
        resource_type="workflow_gate",
        title="ValidParamFirst",
        keeper_uid=rec_ok,
        before={
            "record_uid": rec_ok,
            "parameters": {
                "approvals_needed": 1,
                "require_reason": True,
                "access_duration": "30m",
            },
            "approvers": [{"type": "user", "email": "sec@example.com", "escalation": False}],
        },
        after={
            "uid_ref": "wg.ok",
            "name": "ValidParamFirst",
            "trigger": {
                "pam_configuration_uid_ref": rec_ok,
                "require_justification": True,
                "max_session_minutes": 60,
            },
            "steps": [
                {
                    "name": "security",
                    "approval_type": "any_approver",
                    "approvers": [{"email": "sec@example.com"}],
                }
            ],
        },
    )

    for bad_live in unverified_live_states:
        # Must NEVER silently match as NOOP against either empty/auto or user manifest!
        auto_diff = compute_workflow_gate_diff(auto_manifest, {rec_bad: bad_live})
        user_diff = compute_workflow_gate_diff(user_manifest, {rec_bad: bad_live})
        assert [c.kind for c in auto_diff] == [ChangeKind.UPDATE]
        assert [c.kind for c in user_diff] == [ChangeKind.UPDATE]

        # Whole-plan preflight MUST refuse BEFORE executing workflow #1 (both dry_run and live)!
        two_wf_plan = build_plan(
            "workflow-gate",
            [valid_first_change, user_diff[0]],
            ["wg.ok", "wg.bad"],
        )
        router_calls.clear()
        with pytest.raises(CapabilityError):
            provider.apply_workflow_gate_plan(two_wf_plan, dry_run=True)
        with pytest.raises(CapabilityError):
            provider.apply_workflow_gate_plan(two_wf_plan, dry_run=False)
        assert router_calls == []
        assert store[rec_ok].parameters.accessLength == 1_800_000

    # Also refuse malformed/unresolved desired approvers on raw plans before first write!
    for bad_after in (
        {
            "uid_ref": "wg.bad",
            "name": "UnresolvedRef",
            "trigger": {"pam_configuration_uid_ref": rec_bad},
            "steps": [{"name": "sec", "approvers": [{"uid_ref": "unmapped.approver"}]}],
        },
        {
            "uid_ref": "wg.bad",
            "name": "InvalidEmail",
            "trigger": {"pam_configuration_uid_ref": rec_bad},
            "approvers": ["not-an-email"],
            "approvals_needed": 1,
        },
    ):
        bad_desired_change = Change(
            kind=ChangeKind.UPDATE,
            uid_ref="wg.bad",
            resource_type="workflow_gate",
            title="BadDesired",
            keeper_uid=rec_bad,
            before=valid_first_change.before,
            after=bad_after,
        )
        mixed_plan = build_plan(
            "workflow-gate",
            [valid_first_change, bad_desired_change],
            ["wg.ok", "wg.bad"],
        )
        router_calls.clear()
        with pytest.raises(CapabilityError):
            provider.apply_workflow_gate_plan(mixed_plan, dry_run=True)
        with pytest.raises(CapabilityError):
            provider.apply_workflow_gate_plan(mixed_plan, dry_run=False)
        assert router_calls == []


def test_c1d_r2_01_membership_only_raw_update_skips_empty_parameter_update_and_create_partial_failure_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keepercommander.commands.workflow import config_commands

    from keeper_manifest.core.errors import CapabilityError

    rec_uid = "REC_MEM_AAAAAAAAAAAAAA"
    provider, store, router_calls = _install_pinned_workflow_router_harness(
        monkeypatch,
        {
            rec_uid: (
                {"approvals_needed": 1, "require_reason": True, "access_duration": "60m"},
                ["sec@example.com", "stale@example.com"],
            )
        },
    )

    # Membership-only raw UPDATE (no parameter options in after) must NOT trigger
    # WorkflowUpdateCommand("No updates provided"), and must remove stale@example.com.
    mem_only_plan = build_plan(
        "workflow-gate",
        [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="wg.mem",
                resource_type="workflow_gate",
                title="MembershipOnly",
                keeper_uid=rec_uid,
                before={
                    "record_uid": rec_uid,
                    "parameters": {"approvals_needed": 1},
                    "approvers": ["sec@example.com", "stale@example.com"],
                },
                after={
                    "record": rec_uid,
                    "approvers": ["sec@example.com"],
                },
            )
        ],
        ["wg.mem"],
    )
    router_calls.clear()
    outcomes = provider.apply_workflow_gate_plan(mem_only_plan, dry_run=False)
    assert len(outcomes) == 1
    assert outcomes[0].action == "update"
    assert router_calls == [
        ("delete_workflow_approvers", rec_uid, ["stale@example.com"]),
        ("read_workflow_config", rec_uid, None),
    ]
    assert [a.user for a in store[rec_uid].approvers] == ["sec@example.com"]

    # Real WorkflowCreateCommand catches add_workflow_approvers router errors and prints a warning;
    # apply_workflow_gate_plan must detect that partial failure and fail closed with CapabilityError.
    orig_router = config_commands._post_request_to_router

    def _failing_add_router(
        params_arg: object,
        endpoint: str,
        rq_proto: Any = None,
        rs_type: Any = None,
    ) -> Any:
        if endpoint == "add_workflow_approvers":
            raise RuntimeError("synthetic router add-approver failure")
        return orig_router(params_arg, endpoint, rq_proto=rq_proto, rs_type=rs_type)

    monkeypatch.setattr(config_commands, "_post_request_to_router", _failing_add_router)
    rec_new = "REC_NEW_AAAAAAAAAAAAAA"
    create_plan = build_plan(
        "workflow-gate",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="wg.new",
                resource_type="workflow_gate",
                title="NewGate",
                after={
                    "name": "NewGate",
                    "trigger": {
                        "pam_configuration_uid_ref": rec_new,
                        "require_justification": True,
                        "max_session_minutes": 60,
                    },
                    "steps": [
                        {
                            "name": "security",
                            "approval_type": "any_approver",
                            "approvers": [{"email": "sec@example.com"}],
                        }
                    ],
                },
            )
        ],
        ["wg.new"],
    )
    with pytest.raises(CapabilityError):
        provider.apply_workflow_gate_plan(create_plan, dry_run=False)


def test_c1d_r4_01_returned_router_errors_and_partial_effects_fail_closed_and_stop_dependent_writes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keepercommander import utils
    from keepercommander.commands.workflow import config_commands
    from keepercommander.proto import workflow_pb2

    from keeper_manifest.core.errors import CapabilityError

    def _doc_for(
        rec_uid: str,
        emails: list[str],
        *,
        approval_type: str = "any_approver",
        clear_steps: bool = False,
    ) -> dict[str, Any]:
        return {
            "schema": "workflow-gate.v1",
            "name": "workflow-gate",
            "workflows": [
                {
                    "uid_ref": f"wg.{rec_uid}",
                    "name": "SyntheticGate",
                    "trigger": {
                        "pam_configuration_uid_ref": rec_uid,
                        "require_justification": True,
                        "max_session_minutes": 60,
                    },
                    "steps": (
                        []
                        if clear_steps
                        else [
                            {
                                "name": "approval",
                                "approval_type": approval_type,
                                "approvers": [{"email": email} for email in emails],
                            }
                        ]
                    ),
                }
            ],
        }

    def _install_failure_router(
        monkeypatch_arg: pytest.MonkeyPatch,
        initial: dict[str, tuple[dict[str, Any], list[str]]],
        endpoint_modes: dict[str, str],
    ) -> tuple[_Provider, dict[str, Any], list[tuple[str, str, Any]]]:
        provider, store, router_calls = _install_pinned_workflow_router_harness(
            monkeypatch_arg, initial
        )
        base_router = config_commands._post_request_to_router

        def _router(
            params_arg: object,
            endpoint: str,
            rq_proto: Any = None,
            rs_type: Any = None,
        ) -> Any:
            mode = endpoint_modes.get(endpoint)
            if mode == "return_error":
                if endpoint in ("create_workflow_config", "update_workflow_config"):
                    rec_uid = utils.base64_url_encode(rq_proto.resource.value)
                    router_calls.append((endpoint, rec_uid, "returned_error"))
                else:
                    rec_uid = utils.base64_url_encode(rq_proto.parameters.resource.value)
                    users = [a.user for a in rq_proto.approvers]
                    router_calls.append((endpoint, rec_uid, list(users)))
                return {"success": False, "error": "Synthetic rejected operation"}
            if mode in ("partial", "silent_partial") and endpoint == "add_workflow_approvers":
                rec_uid = utils.base64_url_encode(rq_proto.parameters.resource.value)
                users = [a.user for a in rq_proto.approvers]
                router_calls.append((endpoint, rec_uid, list(users)))
                cfg = store[rec_uid]
                existing_lower = {a.user.lower() for a in cfg.approvers}
                for ap in list(rq_proto.approvers)[:1]:
                    if ap.user.lower() not in existing_lower:
                        new_ap = workflow_pb2.WorkflowApprover()
                        new_ap.CopyFrom(ap)
                        cfg.approvers.append(new_ap)
                        existing_lower.add(ap.user.lower())
                if mode == "partial":
                    return {"success": False, "error": "Synthetic partial member add"}
                return None
            if mode in ("partial", "silent_partial") and endpoint == "delete_workflow_approvers":
                rec_uid = utils.base64_url_encode(rq_proto.parameters.resource.value)
                users = [a.user for a in rq_proto.approvers]
                router_calls.append((endpoint, rec_uid, list(users)))
                first_only = {u.lower() for u in sorted(users)[:1]}
                cfg = store[rec_uid]
                kept = [a for a in cfg.approvers if a.user.lower() not in first_only]
                del cfg.approvers[:]
                for ap in kept:
                    cfg.approvers.append(ap)
                if mode == "partial":
                    return {"success": False, "error": "Synthetic partial member delete"}
                return None
            return base_router(params_arg, endpoint, rq_proto=rq_proto, rs_type=rs_type)

        monkeypatch_arg.setattr(config_commands, "_post_request_to_router", _router)
        return provider, store, router_calls

    rec_uid = "REC_R401_AAAAAAAAAAAAA"

    # 1) add_error: returned HTTP-200 error dict on add_workflow_approvers raises CapabilityError
    #    and stops BEFORE update_workflow_config.
    provider, store, router_calls = _install_failure_router(
        monkeypatch,
        {
            rec_uid: (
                {"approvals_needed": 1, "require_reason": True, "access_duration": "60m"},
                ["a@example.com"],
            )
        },
        {"add_workflow_approvers": "return_error"},
    )
    doc = _doc_for(rec_uid, ["a@example.com", "unknown@example.com"], approval_type="any_approver")
    provider._manifest_source = doc
    changes = compute_workflow_gate_diff(
        WorkflowGateManifestV1.model_validate(doc), provider.discover_workflow_gates(doc)
    )
    router_calls.clear()
    with pytest.raises(CapabilityError):
        provider.apply_workflow_gate_plan(
            build_plan("workflow-gate", changes, [c.uid_ref or "" for c in changes]),
            dry_run=False,
        )
    assert [c[0] for c in router_calls if c[0] != "read_workflow_config"] == [
        "add_workflow_approvers"
    ]
    assert [a.user for a in store[rec_uid].approvers] == ["a@example.com"]

    # 2) add_partial (returned error dict AND silent partial): only 1 of 2 added -> stops BEFORE
    #    raising approvals_needed=2 or deleting old@example.com!
    for add_mode in ("partial", "silent_partial"):
        provider, store, router_calls = _install_failure_router(
            monkeypatch,
            {
                rec_uid: (
                    {"approvals_needed": 1, "require_reason": True, "access_duration": "60m"},
                    ["old@example.com"],
                )
            },
            {"add_workflow_approvers": add_mode},
        )
        doc = _doc_for(
            rec_uid,
            ["new1@example.com", "unknown@example.com"],
            approval_type="all_approvers",
        )
        provider._manifest_source = doc
        changes = compute_workflow_gate_diff(
            WorkflowGateManifestV1.model_validate(doc), provider.discover_workflow_gates(doc)
        )
        router_calls.clear()
        with pytest.raises(CapabilityError):
            provider.apply_workflow_gate_plan(
                build_plan("workflow-gate", changes, [c.uid_ref or "" for c in changes]),
                dry_run=False,
            )
        assert [c[0] for c in router_calls if c[0] != "read_workflow_config"] == [
            "add_workflow_approvers"
        ]
        assert [a.user for a in store[rec_uid].approvers] == [
            "old@example.com",
            "new1@example.com",
        ]
        assert store[rec_uid].parameters.approvalsNeeded == 1

    # 3) delete_error: returned error dict leaves stale@example.com -> raises CapabilityError.
    provider, store, router_calls = _install_failure_router(
        monkeypatch,
        {
            rec_uid: (
                {"approvals_needed": 1, "require_reason": True, "access_duration": "60m"},
                ["a@example.com", "stale@example.com"],
            )
        },
        {"delete_workflow_approvers": "return_error"},
    )
    doc = _doc_for(rec_uid, ["a@example.com"], approval_type="any_approver")
    provider._manifest_source = doc
    changes = compute_workflow_gate_diff(
        WorkflowGateManifestV1.model_validate(doc), provider.discover_workflow_gates(doc)
    )
    router_calls.clear()
    with pytest.raises(CapabilityError):
        provider.apply_workflow_gate_plan(
            build_plan("workflow-gate", changes, [c.uid_ref or "" for c in changes]),
            dry_run=False,
        )
    assert [a.user for a in store[rec_uid].approvers] == ["a@example.com", "stale@example.com"]

    # 4) delete_partial: removes only stale1@example.com, leaving stale2@example.com -> raises CapabilityError.
    for del_mode in ("partial", "silent_partial"):
        provider, store, router_calls = _install_failure_router(
            monkeypatch,
            {
                rec_uid: (
                    {"approvals_needed": 1, "require_reason": True, "access_duration": "60m"},
                    ["keep@example.com", "stale1@example.com", "stale2@example.com"],
                )
            },
            {"delete_workflow_approvers": del_mode},
        )
        doc = _doc_for(rec_uid, ["keep@example.com"], approval_type="any_approver")
        provider._manifest_source = doc
        changes = compute_workflow_gate_diff(
            WorkflowGateManifestV1.model_validate(doc), provider.discover_workflow_gates(doc)
        )
        router_calls.clear()
        with pytest.raises(CapabilityError):
            provider.apply_workflow_gate_plan(
                build_plan("workflow-gate", changes, [c.uid_ref or "" for c in changes]),
                dry_run=False,
            )
        assert [a.user for a in store[rec_uid].approvers] == [
            "keep@example.com",
            "stale2@example.com",
        ]

    # 5) update_quorum_lower_error_before_clear: update_workflow_config returns error without lowering
    #    approvalsNeeded from 1 -> 0; MUST fail closed BEFORE delete_workflow_approvers!
    provider, store, router_calls = _install_failure_router(
        monkeypatch,
        {
            rec_uid: (
                {"approvals_needed": 1, "require_reason": True, "access_duration": "60m"},
                ["a@example.com"],
            )
        },
        {"update_workflow_config": "return_error"},
    )
    doc = _doc_for(rec_uid, [], clear_steps=True)
    provider._manifest_source = doc
    changes = compute_workflow_gate_diff(
        WorkflowGateManifestV1.model_validate(doc), provider.discover_workflow_gates(doc)
    )
    router_calls.clear()
    with pytest.raises(CapabilityError):
        provider.apply_workflow_gate_plan(
            build_plan("workflow-gate", changes, [c.uid_ref or "" for c in changes]),
            dry_run=False,
        )
    assert [c[0] for c in router_calls if c[0] != "read_workflow_config"] == [
        "update_workflow_config"
    ]
    assert [a.user for a in store[rec_uid].approvers] == ["a@example.com"]
    assert store[rec_uid].parameters.approvalsNeeded == 1

    # 6) CREATE returned error / partial add without raised exception -> raises CapabilityError!
    for create_modes in (
        {"add_workflow_approvers": "return_error"},
        {"add_workflow_approvers": "partial"},
        {"create_workflow_config": "return_error"},
    ):
        provider, store, router_calls = _install_failure_router(monkeypatch, {}, create_modes)
        doc = _doc_for(rec_uid, ["a@example.com", "b@example.com"], approval_type="all_approvers")
        provider._manifest_source = doc
        changes = compute_workflow_gate_diff(
            WorkflowGateManifestV1.model_validate(doc), provider.discover_workflow_gates(doc)
        )
        router_calls.clear()
        with pytest.raises(CapabilityError):
            provider.apply_workflow_gate_plan(
                build_plan("workflow-gate", changes, [c.uid_ref or "" for c in changes]),
                dry_run=False,
            )


def test_c1d_r4_02_raw_membership_updates_with_unknown_malformed_or_excess_prior_quorum_refuse_whole_plan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.core.errors import CapabilityError

    rec_ok = "REC_R402_OK_AAAAAAAAAA"
    rec_bad = "REC_R402_BAD_AAAAAAAAA"
    provider, store, router_calls = _install_pinned_workflow_router_harness(
        monkeypatch,
        {
            rec_ok: (
                {"approvals_needed": 1, "require_reason": True, "access_duration": "30m"},
                ["sec@example.com"],
            ),
            rec_bad: (
                {"approvals_needed": 1, "require_reason": True, "access_duration": "60m"},
                ["a@example.com"],
            ),
        },
    )

    valid_first_change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="wg.ok",
        resource_type="workflow_gate",
        title="ValidParamFirst",
        keeper_uid=rec_ok,
        before={
            "record_uid": rec_ok,
            "parameters": {
                "approvals_needed": 1,
                "require_reason": True,
                "access_duration": "30m",
            },
            "approvers": [{"type": "user", "email": "sec@example.com", "escalation": False}],
        },
        after={
            "uid_ref": "wg.ok",
            "name": "ValidParamFirst",
            "trigger": {
                "pam_configuration_uid_ref": rec_ok,
                "require_justification": True,
                "max_session_minutes": 60,
            },
            "steps": [
                {
                    "name": "security",
                    "approval_type": "any_approver",
                    "approvers": [{"email": "sec@example.com"}],
                }
            ],
        },
    )

    # 1) Exact C1D-R3-02 counterexample (standalone + 2nd in multi-workflow plan):
    exact_r3_02 = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="wg.raw",
        resource_type="workflow_gate",
        title="raw",
        keeper_uid=rec_bad,
        before={"approvers": ["a@example.com"]},
        after={"record": rec_bad, "approvers": []},
    )
    for target_plan in (
        build_plan("workflow-gate", [exact_r3_02], ["wg.raw"]),
        build_plan("workflow-gate", [valid_first_change, exact_r3_02], ["wg.ok", "wg.raw"]),
    ):
        router_calls.clear()
        with pytest.raises(CapabilityError):
            provider.apply_workflow_gate_plan(target_plan, dry_run=True)
        with pytest.raises(CapabilityError):
            provider.apply_workflow_gate_plan(target_plan, dry_run=False)
        assert router_calls == []
    assert [a.user for a in store[rec_bad].approvers] == ["a@example.com"]
    assert store[rec_bad].parameters.approvalsNeeded == 1
    assert store[rec_ok].parameters.accessLength == 1_800_000

    # 2) Unknown, malformed, boolean, negative, or excess prior quorum variants on raw UPDATEs:
    bad_raw_updates: list[tuple[dict[str, Any], dict[str, Any]]] = [
        (
            {"approvers": ["a@example.com"], "parameters": None},
            {"record": rec_bad, "approvers": []},
        ),
        (
            {"approvers": ["a@example.com"], "parameters": "bad"},
            {"record": rec_bad, "approvers": []},
        ),
        ({"approvers": ["a@example.com"], "parameters": {}}, {"record": rec_bad, "approvers": []}),
        (
            {"approvers": ["a@example.com"], "parameters": {"approvals_needed": None}},
            {"record": rec_bad, "approvers": []},
        ),
        (
            {"approvers": ["a@example.com"], "parameters": {"approvals_needed": True}},
            {"record": rec_bad, "approvers": ["a@example.com", "b@example.com"]},
        ),
        (
            {"approvers": ["a@example.com"], "parameters": {"approvals_needed": False}},
            {"record": rec_bad, "approvers": []},
        ),
        (
            {"approvers": ["a@example.com"], "parameters": {"approvals_needed": -1}},
            {"record": rec_bad, "approvers": ["a@example.com"]},
        ),
        (
            {"approvers": ["a@example.com"], "parameters": {"approvals_needed": "1"}},
            {"record": rec_bad, "approvers": ["a@example.com", "b@example.com"]},
        ),
        (
            {"approvers": ["a@example.com"], "parameters": {"approvals_needed": 1.5}},
            {"record": rec_bad, "approvers": ["a@example.com", "b@example.com"]},
        ),
        # Known prior quorum exceeding desired membership when approvals_needed omitted in after:
        (
            {
                "approvers": ["a@example.com", "b@example.com"],
                "parameters": {"approvals_needed": 2},
            },
            {"record": rec_bad, "approvers": ["a@example.com"]},
        ),
        (
            {"approvers": ["a@example.com"], "parameters": {"approvals_needed": 1}},
            {"record": rec_bad, "approvers": []},
        ),
        # Boolean approvals_needed in after:
        (
            {"approvers": ["a@example.com"], "parameters": {"approvals_needed": 1}},
            {"record": rec_bad, "approvers": ["a@example.com"], "approvals_needed": True},
        ),
        (
            {"approvers": ["a@example.com"], "parameters": {"approvals_needed": 1}},
            {"record": rec_bad, "approvers": [], "approvals_needed": False},
        ),
    ]
    for bad_before, bad_after in bad_raw_updates:
        bad_chg = Change(
            kind=ChangeKind.UPDATE,
            uid_ref="wg.bad",
            resource_type="workflow_gate",
            title="BadQuorum",
            keeper_uid=rec_bad,
            before=bad_before,
            after=bad_after,
        )
        mixed_plan = build_plan("workflow-gate", [valid_first_change, bad_chg], ["wg.ok", "wg.bad"])
        router_calls.clear()
        with pytest.raises(CapabilityError):
            provider.apply_workflow_gate_plan(mixed_plan, dry_run=True)
        with pytest.raises(CapabilityError):
            provider.apply_workflow_gate_plan(mixed_plan, dry_run=False)
        assert router_calls == []

    # 3) compute_workflow_gate_diff must NEVER match boolean live approvals_needed as NOOP (True==1, False==0)!
    manifest_one = WorkflowGateManifestV1.model_validate(
        {
            "schema": "workflow-gate.v1",
            "name": "workflow-gate",
            "workflows": [
                {
                    "uid_ref": "wg.bool1",
                    "name": "BoolOne",
                    "trigger": {
                        "pam_configuration_uid_ref": rec_bad,
                        "require_justification": True,
                        "max_session_minutes": 60,
                    },
                    "steps": [
                        {
                            "name": "sec",
                            "approval_type": "any_approver",
                            "approvers": [{"email": "a@example.com"}],
                        }
                    ],
                }
            ],
        }
    )
    manifest_zero = WorkflowGateManifestV1.model_validate(
        {
            "schema": "workflow-gate.v1",
            "name": "workflow-gate",
            "workflows": [
                {
                    "uid_ref": "wg.bool0",
                    "name": "BoolZero",
                    "trigger": {
                        "pam_configuration_uid_ref": rec_bad,
                        "require_justification": True,
                        "max_session_minutes": 60,
                    },
                    "steps": [],
                }
            ],
        }
    )
    diff_true = compute_workflow_gate_diff(
        manifest_one,
        {
            rec_bad: {
                "record_uid": rec_bad,
                "parameters": {
                    "approvals_needed": True,
                    "require_reason": True,
                    "access_duration": "60m",
                },
                "approvers": [{"email": "a@example.com"}],
            }
        },
    )
    diff_false = compute_workflow_gate_diff(
        manifest_zero,
        {
            rec_bad: {
                "record_uid": rec_bad,
                "parameters": {
                    "approvals_needed": False,
                    "require_reason": True,
                    "access_duration": "60m",
                },
                "approvers": [],
            }
        },
    )
    assert [c.kind for c in diff_true] == [ChangeKind.UPDATE]
    assert [c.kind for c in diff_false] == [ChangeKind.UPDATE]
