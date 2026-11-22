"""Tests for device-approval.v1 manifest family.

Covers:
- JSON schema is valid, status='wired', required fields present
- Pydantic model loads example manifest correctly
- Diff produces CREATE rows for each approval entry
- NOOP for already-approved entries (live state provided)
- Mock provider apply returns 'create' outcomes for pending entries
- Mock provider apply respects dry_run flag
- CLI plan (mock) exits 0 or 2 on example manifest
- CLI apply (mock) exits 0 on example manifest
- Schema is registered in SCHEMA_RESOURCE_BY_FAMILY
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import yaml

from keeper_manifest.core.device_approval_diff import compute_device_approval_diff
from keeper_manifest.core.models_device_approval import (
    DEVICE_APPROVAL_FAMILY,
    DeviceApprovalManifestV1,
)
from keeper_manifest.core.planner import build_plan
from keeper_manifest.core.schema import SCHEMA_RESOURCE_BY_FAMILY
from keeper_manifest.providers.mock import MockProvider

REPO_ROOT = Path(__file__).resolve().parents[2]
EXAMPLE_PATH = REPO_ROOT / "examples" / "device-approval" / "acme-device-auto-approval.yaml"
SCHEMA_DIR = REPO_ROOT / "src" / "keeper_manifest" / "core" / "schemas" / "device-approval"


# ---------------------------------------------------------------------------
# Schema tests
# ---------------------------------------------------------------------------


def test_device_approval_schema_registered():
    assert DEVICE_APPROVAL_FAMILY in SCHEMA_RESOURCE_BY_FAMILY


def test_device_approval_schema_file_exists():
    schema_files = list(SCHEMA_DIR.glob("*.json"))
    assert schema_files, f"No JSON schema found in {SCHEMA_DIR}"


def test_device_approval_schema_valid_json():
    schema_file = next(SCHEMA_DIR.glob("*.json"))
    data = json.loads(schema_file.read_text())
    assert data.get("title") == "device-approval.v1"


def test_device_approval_schema_status_wired():
    schema_file = next(SCHEMA_DIR.glob("*.json"))
    data = json.loads(schema_file.read_text())
    status = data.get("x-keeper-live-proof", {}).get("status")
    assert status == "supported", f"Expected status=supported, got {status!r}"


def test_device_approval_schema_required_fields():
    schema_file = next(SCHEMA_DIR.glob("*.json"))
    data = json.loads(schema_file.read_text())
    required = data.get("required", [])
    assert "schema" in required
    assert "name" in required


# ---------------------------------------------------------------------------
# Model tests
# ---------------------------------------------------------------------------


def test_device_approval_model_minimal():
    manifest = DeviceApprovalManifestV1.model_validate(
        {
            "schema": "device-approval.v1",
            "name": "test-approval",
        }
    )
    assert manifest.name == "test-approval"
    assert manifest.approvals == []


def test_device_approval_model_with_approvals():
    manifest = DeviceApprovalManifestV1.model_validate(
        {
            "schema": "device-approval.v1",
            "name": "test-approval",
            "approvals": [
                {"uid_ref": "approval.alice", "email": "alice@example.com"},
                {"uid_ref": "approval.bob", "email": "bob@example.com", "device_id": "abc123"},
            ],
        }
    )
    assert len(manifest.approvals) == 2
    assert manifest.approvals[0].email == "alice@example.com"
    assert manifest.approvals[1].device_id == "abc123"


def test_device_approval_example_loads():
    raw = EXAMPLE_PATH.read_text()
    doc = yaml.safe_load(raw)
    manifest = DeviceApprovalManifestV1.model_validate(doc)
    assert manifest.name == "acme-device-auto-approval"
    assert len(manifest.approvals) >= 2


# ---------------------------------------------------------------------------
# Diff tests
# ---------------------------------------------------------------------------


def test_device_approval_diff_creates_for_pending():
    manifest = DeviceApprovalManifestV1.model_validate(
        {
            "schema": "device-approval.v1",
            "name": "test-approval",
            "approvals": [
                {"uid_ref": "approval.alice", "email": "alice@example.com"},
                {"uid_ref": "approval.bob", "email": "bob@example.com"},
            ],
        }
    )
    changes = compute_device_approval_diff(manifest, live=None)
    assert len(changes) == 2
    kinds = {c.kind.value for c in changes}
    assert "create" in kinds


def test_device_approval_diff_noop_for_already_approved():
    from keeper_manifest.core.diff import ChangeKind

    manifest = DeviceApprovalManifestV1.model_validate(
        {
            "schema": "device-approval.v1",
            "name": "test-approval",
            "approvals": [
                {"uid_ref": "approval.alice", "email": "alice@example.com"},
                {"uid_ref": "approval.bob", "email": "bob@example.com"},
            ],
        }
    )
    live = {"approval.alice": {"approved": True, "email": "alice@example.com"}}
    changes = compute_device_approval_diff(manifest, live=live)
    by_uid = {c.uid_ref: c for c in changes}
    assert by_uid["approval.alice"].kind == ChangeKind.NOOP
    assert by_uid["approval.bob"].kind == ChangeKind.CREATE


def test_device_approval_diff_resource_type():
    manifest = DeviceApprovalManifestV1.model_validate(
        {
            "schema": "device-approval.v1",
            "name": "test-approval",
            "approvals": [
                {"uid_ref": "approval.alice", "email": "alice@example.com"},
            ],
        }
    )
    changes = compute_device_approval_diff(manifest)
    assert all(c.resource_type == "device_approval" for c in changes)


# ---------------------------------------------------------------------------
# Mock provider apply tests
# ---------------------------------------------------------------------------


def test_mock_apply_device_approval_creates():
    manifest = DeviceApprovalManifestV1.model_validate(
        {
            "schema": "device-approval.v1",
            "name": "test-approval",
            "approvals": [
                {"uid_ref": "approval.alice", "email": "alice@example.com"},
            ],
        }
    )
    changes = compute_device_approval_diff(manifest)
    plan = build_plan("test-approval", changes, ["approval.alice"])
    provider = MockProvider("test-approval")
    outcomes = provider.apply_device_approval_plan(plan)
    assert len(outcomes) == 1
    assert outcomes[0].action == "create"
    assert outcomes[0].details.get("approved") is True


def test_mock_apply_device_approval_dry_run():
    manifest = DeviceApprovalManifestV1.model_validate(
        {
            "schema": "device-approval.v1",
            "name": "test-approval",
            "approvals": [
                {"uid_ref": "approval.alice", "email": "alice@example.com"},
            ],
        }
    )
    changes = compute_device_approval_diff(manifest)
    plan = build_plan("test-approval", changes, ["approval.alice"])
    provider = MockProvider("test-approval")
    outcomes = provider.apply_device_approval_plan(plan, dry_run=True)
    assert len(outcomes) == 1
    assert outcomes[0].action == "create"
    assert outcomes[0].details.get("dry_run") is True


def test_mock_apply_device_approval_noop_entries():

    manifest = DeviceApprovalManifestV1.model_validate(
        {
            "schema": "device-approval.v1",
            "name": "test-approval",
            "approvals": [
                {"uid_ref": "approval.alice", "email": "alice@example.com"},
                {"uid_ref": "approval.bob", "email": "bob@example.com"},
            ],
        }
    )
    live = {"approval.alice": {"approved": True}}
    changes = compute_device_approval_diff(manifest, live=live)
    plan = build_plan("test-approval", changes, ["approval.alice", "approval.bob"])
    # NOOP changes live in plan.noops - plan.ordered() filters them out
    assert len(plan.noops) == 1
    assert plan.noops[0].uid_ref == "approval.alice"
    provider = MockProvider("test-approval")
    outcomes = provider.apply_device_approval_plan(plan)
    # Only bob's CREATE is in outcomes; alice is NOOP (not iterated by plan.ordered())
    assert len(outcomes) == 1
    assert outcomes[0].uid_ref == "approval.bob"
    assert outcomes[0].action == "create"


# ---------------------------------------------------------------------------
# CLI integration tests
# ---------------------------------------------------------------------------


def test_cli_plan_device_approval_mock():
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "keeper_manifest",
            "plan",
            "--provider",
            "mock",
            str(EXAMPLE_PATH),
        ],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
    )
    assert result.returncode in (0, 2), (
        f"Expected exit 0 (clean) or 2 (changes), got {result.returncode}\n"
        f"stdout: {result.stdout}\nstderr: {result.stderr}"
    )


def test_cli_apply_device_approval_mock(tmp_path: Path):
    manifest_copy = tmp_path / EXAMPLE_PATH.name
    manifest_copy.write_text(EXAMPLE_PATH.read_text(encoding="utf-8"), encoding="utf-8")
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "keeper_manifest",
            "apply",
            "--provider",
            "mock",
            "--yes",
            str(manifest_copy),
        ],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
    )
    assert result.returncode == 0, (
        f"Expected exit 0, got {result.returncode}\n"
        f"stdout: {result.stdout}\nstderr: {result.stderr}"
    )


def test_cli_validate_device_approval():
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "keeper_manifest",
            "validate",
            str(EXAMPLE_PATH),
        ],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
    )
    assert result.returncode == 0, f"validate failed: {result.stdout}\n{result.stderr}"
