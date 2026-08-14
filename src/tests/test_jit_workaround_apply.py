"""Commander apply coverage for the JIT PAM-workflow workaround."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from keeper_manifest.core import Change, ChangeKind, build_plan
from keeper_manifest.core.models_jit import JitManifestV1
from keeper_manifest.providers._commander_mixins.workflow_epm import _WorkflowEpmMixin
from keeper_manifest.providers.mock import MockProvider

REPO_ROOT = Path(__file__).resolve().parents[2]


class _Provider(_WorkflowEpmMixin):
    def __init__(self) -> None:
        self._manifest_source: dict[str, Any] = {"schema": "jit-access.v1"}
        self._params = object()

    def _get_keeper_params(self) -> object:
        return self._params

    def _with_keeper_session_refresh(self, fn: Any, *args: Any, **kwargs: Any) -> Any:
        return fn(*args, **kwargs)


def _jit_plan(after: dict[str, Any]) -> Any:
    uid = str(after.get("uid_ref") or "res.vendor-db")
    return build_plan(
        "jit-vendor",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref=uid,
                resource_type="jit_access",
                title="vendor-db-access",
                after=after,
            )
        ],
        [uid],
    )


def test_apply_jit_access_plan_dry_run_composes_workflow_and_provision() -> None:
    provider = _Provider()
    plan = _jit_plan(
        {
            "policy_name": "vendor-db-access",
            "uid_ref": "keeper-vault:records:REC_RESOURCE",
            "justification_required": True,
            "window": {"duration_minutes": 45},
            "approval": {
                "mode": "single",
                "approvers": ["security@example.com"],
            },
            "principal": "contractor-alice@vendor.example.com",
            "pam_config_uid": "PAM_CONFIG_UID",
            "rotation_on_release": {"policy_ref": "rotation-policy.v1/vendor-db"},
        }
    )

    outcomes = provider.apply_jit_access_plan(plan, dry_run=True)

    workflow = next(row for row in outcomes if row.details.get("would") == "workflow_create")
    assert workflow.action == "would_apply"
    assert workflow.details["native"] == "pam workflow create"
    assert workflow.details["kwargs"] == {
        "record": "REC_RESOURCE",
        "approvals_needed": 1,
        "approver": ["security@example.com"],
        "checkout": True,
        "start_on_approval": True,
        "require_reason": True,
        "duration": "45m",
    }

    provision = next(
        row for row in outcomes if row.details.get("would") == "pam_access_user_provision"
    )
    assert provision.details["native"] == "pam access user provision"
    assert provision.details["kwargs"] == {
        "config_uid": "PAM_CONFIG_UID",
        "username": "contractor-alice@vendor.example.com",
        "save_record": True,
    }
    assert provision.details["commander_18x_gap"] == "full JIT policy lifecycle"


def test_apply_jit_access_plan_without_principal_documents_provision_gap() -> None:
    provider = _Provider()
    plan = _jit_plan(
        {
            "policy_name": "break-glass",
            "uid_ref": "REC_RESOURCE",
            "justification_required": True,
            "window": {"duration_minutes": 30},
            "approval": {"mode": "dual", "approvers": ["a@example.com", "b@example.com"]},
        }
    )

    outcomes = provider.apply_jit_access_plan(plan, dry_run=True)

    assert any(row.details.get("would") == "workflow_create" for row in outcomes)
    provision_gap = next(row for row in outcomes if row.action == "noop")
    assert provision_gap.details["reason"] == (
        "PAM access user provision requires principal/username and pam_config_uid"
    )


def test_mock_apply_jit_access_plan_alias_updates_jit_binding_state() -> None:
    provider = MockProvider("jit-vendor")
    plan = _jit_plan({"uid_ref": "res.vendor-db", "window_minutes": 15})

    outcomes = provider.apply_jit_access_plan(plan, dry_run=False)

    assert outcomes[0].action == "create"
    assert provider.jit_bindings_snapshot()["res.vendor-db"]["window_minutes"] == 15


def test_jit_policy_extra_fields_reach_apply_payload() -> None:
    from keeper_manifest.cli.main import _build_jit_policy_changes

    manifest = JitManifestV1.model_validate(
        {
            "schema": "jit-access.v1",
            "name": "jit-vendor",
            "policies": [
                {
                    "name": "vendor-db-access",
                    "principal": "contractor-alice@vendor.example.com",
                    "pam_config_uid": "PAM_CONFIG_UID",
                    "approval_required": True,
                    "resources": [
                        {
                            "uid_ref": "keeper-vault:records:REC_RESOURCE",
                            "role": "admin",
                            "rotation_record_uid": "PAM_USER_UID",
                        }
                    ],
                }
            ],
        }
    )

    changes = _build_jit_policy_changes(manifest, provider=MockProvider("jit-vendor"))

    payload = changes[0].after
    assert payload["principal"] == "contractor-alice@vendor.example.com"
    assert payload["pam_config_uid"] == "PAM_CONFIG_UID"
    assert payload["approval_required"] is True
    assert payload["rotation_record_uid"] == "PAM_USER_UID"


def test_jit_schema_documents_vendor_pam_workaround_metadata() -> None:
    schema = json.loads(
        (
            REPO_ROOT / "src/keeper_manifest/core/schemas/jit-access/jit-access.v1.schema.json"
        ).read_text()
    )

    assert schema["x-keeper-planned"] == {
        "target_release": "Commander 18.x (Vendor PAM)",
        "current_workaround": (
            "PAM workflow approval gate + pam access user provision + rotation-on-release"
        ),
        "notes": (
            "Full declarative JIT policy lifecycle pending Vendor PAM API GA. "
            "Current workaround covers approval-gated temporary access pattern."
        ),
    }


def test_vendor_access_example_models_workflow_gated_pam_access() -> None:
    privileged_access = yaml.safe_load(
        (REPO_ROOT / "examples/jit/acme-jit-vendor-access.yaml").read_text()
    )
    workflow = yaml.safe_load(
        (REPO_ROOT / "examples/jit/acme-jit-vendor-workflow.yaml").read_text()
    )

    assert privileged_access["schema"] == "keeper-privileged-access.v1"
    assert privileged_access["pam_configuration_uid_ref"] == "pam.production-db"
    assert privileged_access["users"] == [
        {
            "uid_ref": "vendor.contractor-alice",
            "principal": "contractor-alice@vendor.example.com",
            "provider": "generic",
            "enabled": True,
            "pam_configuration_uid_ref": "pam.production-db",
        }
    ]

    workflow_row = workflow["workflows"][0]
    assert workflow["schema"] == "keeper-workflow.v1"
    assert workflow_row["name"] == "Vendor Access Approval"
    assert workflow_row["requires_approval"] is True
    assert workflow_row["resource_uid_ref"] == "pam.production-db"
    assert workflow_row["approver_uid_refs"] == ["keeper-workflow:approvers:security-team"]
