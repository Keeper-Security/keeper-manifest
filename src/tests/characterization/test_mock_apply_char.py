"""Characterization tests for current MockProvider apply behavior."""

from __future__ import annotations

from keeper_manifest.core import (
    build_plan,
    compute_vault_diff,
    load_vault_manifest,
    vault_record_apply_order,
)
from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.metadata import MARKER_FIELD_LABEL
from keeper_manifest.core.models_workflow import (
    WorkflowApprover,
    WorkflowConfig,
    WorkflowManifestV1,
)
from keeper_manifest.core.msp_diff import compute_msp_diff
from keeper_manifest.core.msp_graph import msp_apply_order
from keeper_manifest.core.msp_models import load_msp_manifest
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.workflow_diff import compute_workflow_diff
from keeper_manifest.providers import MockProvider


def test_vault_apply_writes_current_marker_shape_and_replan_is_noop() -> None:
    manifest_name = "char-vault"
    manifest = load_vault_manifest(
        {
            "schema": "keeper-vault.v1",
            "records": [{"uid_ref": "rec.login", "type": "login", "title": "Login"}],
        }
    )
    provider = MockProvider(manifest_name)

    plan = build_plan(
        manifest_name,
        compute_vault_diff(manifest, provider.discover(), manifest_name=manifest_name),
        vault_record_apply_order(manifest),
    )
    outcomes = provider.apply_plan(plan)

    assert [(out.action, out.uid_ref, out.keeper_uid, out.details) for out in outcomes] == [
        ("create", "rec.login", "dfbfceea1bc85e758da636", {"dry_run": False})
    ]
    live = provider.discover()
    assert len(live) == 1
    marker = live[0].marker or {}
    assert marker["manager"] == "keeper-pam-declarative"
    assert marker["version"] == "1"
    assert marker["uid_ref"] == "rec.login"
    assert marker["manifest"] == manifest_name
    assert marker["resource_type"] == "login"
    assert marker["parent_uid_ref"] is None
    assert marker["applied_by"] == "commander/unknown"
    assert MARKER_FIELD_LABEL in live[0].payload["custom_fields"]

    replan = build_plan(
        manifest_name,
        compute_vault_diff(manifest, provider.discover(), manifest_name=manifest_name),
        vault_record_apply_order(manifest),
    )
    assert [(change.kind, change.uid_ref, change.keeper_uid) for change in replan.changes] == [
        (ChangeKind.NOOP, "rec.login", "dfbfceea1bc85e758da636")
    ]
    # Current generic record apply emits no ApplyOutcome rows for a pure NOOP plan.
    assert provider.apply_plan(replan) == []


def test_msp_apply_current_marker_shape_and_reapply_noop_outcome() -> None:
    manifest = load_msp_manifest(
        {
            "schema": "msp-environment.v1",
            "name": "char-msp",
            "managed_companies": [{"name": "Example Co", "plan": "business", "seats": 3}],
        }
    )
    provider = MockProvider("char-msp")

    plan = build_plan(
        manifest.name,
        compute_msp_diff(manifest, provider.discover_managed_companies()),
        msp_apply_order(manifest),
    )
    outcomes = provider.apply_msp_plan(plan)

    assert [(out.action, out.uid_ref, out.keeper_uid, out.details) for out in outcomes] == [
        (
            "create",
            "Example Co",
            "419207955",
            {"dry_run": False, "mc_enterprise_id": 419207955, "marker_written": True},
        )
    ]
    live = provider.discover_managed_companies()
    assert live == [
        {
            "name": "Example Co",
            "plan": "business",
            "seats": 3,
            "file_plan": None,
            "addons": [],
            "marker": {
                "manager": "char-msp",
                "uid_ref": "Example Co",
                "manifest": "char-msp",
                "resource_type": "managed_company",
            },
            "manager": "char-msp",
            "mc_enterprise_id": 419207955,
        }
    ]

    replan = build_plan(
        manifest.name,
        compute_msp_diff(manifest, provider.discover_managed_companies()),
        msp_apply_order(manifest),
    )
    assert [
        (change.kind, change.uid_ref, change.keeper_uid, change.reason) for change in replan.changes
    ] == [(ChangeKind.NOOP, "Example Co", "419207955", "no drift")]
    assert [(out.action, out.details) for out in provider.apply_msp_plan(replan)] == [
        ("noop", {"dry_run": False, "reason": "no drift"})
    ]


def test_workflow_apply_populates_current_readback_state_and_replan_is_noop() -> None:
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
    changes = compute_workflow_diff(manifest, provider.discover_workflows(manifest))
    plan = build_plan("keeper-workflow", changes, [change.uid_ref or "" for change in changes])

    outcomes = provider.apply_workflow_plan(plan)

    assert [(out.action, out.uid_ref, out.keeper_uid, out.details) for out in outcomes] == [
        (
            "create",
            "ap.lead",
            "ed4fa85602515169810b86",
            {"dry_run": False, "mock": True, "family": "keeper-workflow.v1"},
        ),
        (
            "create",
            "wf.prod",
            "e088f2a0b7f1567a80b4d5",
            {"dry_run": False, "mock": True, "family": "keeper-workflow.v1"},
        ),
    ]
    assert provider.discover_workflows(manifest) == {
        "REC_UID": {
            "record_uid": "REC_UID",
            "parameters": {"approvals_needed": 1},
            "approvers": ["lead@example.com"],
        }
    }

    replan = Plan(
        "keeper-workflow",
        compute_workflow_diff(manifest, provider.discover_workflows(manifest)),
        [change.uid_ref or "" for change in changes],
    )
    assert [
        (change.kind, change.uid_ref, change.keeper_uid, change.reason) for change in replan.changes
    ] == [
        (ChangeKind.NOOP, "ap.lead", "REC_UID", "no drift"),
        (ChangeKind.NOOP, "wf.prod", "REC_UID", "no drift"),
    ]
    assert provider.apply_workflow_plan(replan) == []
