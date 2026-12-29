"""Step 3b regression tests: non-PAM schema/model closure and concrete field parity."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import ValidationError

from keeper_manifest.core import build_plan
from keeper_manifest.core.cmmc_diff import compute_cmmc_diff
from keeper_manifest.core.compliance_diff import compute_compliance_diff
from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.domains.compliance.models_cmmc import CmmcProfileManifestV1
from keeper_manifest.core.domains.compliance.models_compliance import ComplianceBundleManifestV1
from keeper_manifest.core.domains.compliance.models_evidence_stream import (
    ContinuousEvidenceStreamManifestV1,
)
from keeper_manifest.core.domains.pam.models_secret_scanner import SecretScannerBridgeManifestV1
from keeper_manifest.core.domains.spiffe.models_spiffe import SpiffeBindingManifestV1
from keeper_manifest.core.domains.workflow.models_workflow import WorkflowManifestV1
from keeper_manifest.core.errors import CapabilityError, SchemaError
from keeper_manifest.core.evidence_stream_diff import compute_evidence_stream_diff
from keeper_manifest.core.manifest import load_declarative_manifest
from keeper_manifest.core.msp_diff import compute_msp_diff
from keeper_manifest.core.msp_models import MspManifestV1, load_msp_manifest
from keeper_manifest.core.schema import validate_manifest
from keeper_manifest.core.secret_scanner_diff import compute_secret_scanner_diff
from keeper_manifest.core.spiffe_diff import compute_spiffe_diff
from keeper_manifest.core.vault_diff import compute_vault_diff
from keeper_manifest.core.vault_models import VaultManifestV1, load_vault_manifest
from keeper_manifest.core.workflow_diff import compute_workflow_diff
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_cloud import (
    apply_secret_scanner_plan,
)


def test_all_examples_validate_and_load_after_schema_tightening() -> None:
    examples_dir = Path(__file__).resolve().parents[3] / "examples"
    checked = 0
    for path in sorted(examples_dir.rglob("*")):
        if path.suffix not in {".yaml", ".yml"}:
            continue
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(doc, dict) or "schema" not in doc:
            continue
        validate_manifest(doc)
        load_declarative_manifest(path)
        checked += 1
    assert checked >= 200


@pytest.mark.parametrize(
    "doc",
    [
        {"schema": "agent-memory-policy.v1", "name": "mem", "unexpected_key": True},
        {"schema": "ai-act-profile.v1", "name": "ai-act", "unexpected_key": True},
        {"schema": "ai-agent.v1", "unexpected_key": True},
        {"schema": "ai-agent-trust-chain.v1", "name": "tc", "unexpected_key": True},
        {"schema": "cloud-jit.v1", "name": "cj", "unexpected_key": True},
        {"schema": "cmmc-profile.v1", "name": "cmmc", "unexpected_key": True},
        {"schema": "compliance-bundle.v1", "name": "cb", "unexpected_key": True},
        {"schema": "continuous-evidence-stream.v1", "name": "ces", "unexpected_key": True},
        {"schema": "db-access-policy.v1", "name": "db", "unexpected_key": True},
        {"schema": "dora-profile.v1", "name": "dora", "unexpected_key": True},
        {"schema": "gateway-ha.v1", "name": "gha", "unexpected_key": True},
        {"schema": "itsm-approval-gate.v1", "name": "itsm", "unexpected_key": True},
        {"schema": "keeper-agent-kit.v1", "name": "kit", "unexpected_key": True},
        {"schema": "keeper-ai-policy.v1", "name": "aip", "unexpected_key": True},
        {"schema": "keeper-epm.v1", "name": "epm", "unexpected_key": True},
        {"schema": "keeper-tunnel.v1", "name": "tun", "unexpected_key": True},
        {"schema": "mcp-secrets-binding.v1", "name": "mcp", "servers": [], "unexpected_key": True},
        {"schema": "pipeline-ephemeral-environment.v1", "name": "pipe", "unexpected_key": True},
        {"schema": "pqc-policy.v1", "name": "pqc", "unexpected_key": True},
        {"schema": "slack-approval-gate.v1", "name": "slack", "unexpected_key": True},
        {
            "schema": "spiffe-binding.v1",
            "name": "spiffe",
            "trust_domain": "acme.test",
            "allowed_audiences": ["keeper"],
            "rules": [
                {
                    "spiffe_id": "spiffe://acme.test/ns/prod/sa/app",
                    "trust_domain": "acme.test",
                    "unexpected_nested": True,
                }
            ],
        },
    ],
)
def test_tightened_json_schemas_reject_unknown_keys(doc: dict[str, Any]) -> None:
    with pytest.raises(SchemaError):
        validate_manifest(doc)


def test_cmmc_profile_field_parity_and_mapping_report_only_refusal() -> None:
    manifest = CmmcProfileManifestV1.model_validate(
        {
            "schema": "cmmc-profile.v1",
            "name": "cmmc-demo",
            "target_level": "level-3",
            "cage_code": "1ABCD",
            "scope": {"cui_systems": ["pam.db1"], "enclave_boundary": "prod"},
            "mapping_report_only": True,
            "controls": [
                {
                    "practice_id": "3.1.1",
                    "domain": "AC",
                    "description": "Limit system access",
                    "status": "met",
                }
            ],
        }
    )
    changes = compute_cmmc_diff(manifest, live=None)
    assert len(changes) == 1
    payload = changes[0].after
    assert payload["target_level"] == "level-3"
    assert payload["cage_code"] == "1ABCD"
    assert payload["scope"] == {"cui_systems": ["pam.db1"], "enclave_boundary": "prod"}
    assert payload["mapping_report_only"] is True

    with pytest.raises(ValidationError, match="mapping_report_only=false"):
        CmmcProfileManifestV1.model_validate(
            {
                "schema": "cmmc-profile.v1",
                "name": "cmmc-bad",
                "mapping_report_only": False,
            }
        )

    bypassed = manifest.model_copy(update={"mapping_report_only": False})
    with pytest.raises(CapabilityError, match="mapping_report_only=false"):
        compute_cmmc_diff(bypassed, live=None)


def test_compliance_bundle_scope_and_state_planned() -> None:
    manifest = ComplianceBundleManifestV1.model_validate(
        {
            "schema": "compliance-bundle.v1",
            "name": "cb-demo",
            "scope": {"manifest_paths": ["pam.yaml"], "node": "NODE_1"},
            "state": {"last_generated_at": "2026-12-27T00:00:00Z"},
            "controls": [
                {
                    "control_id": "AC-2",
                    "description": "Account management",
                    "report": "compliance-report",
                    "evidence_file": "ac-2.json",
                }
            ],
        }
    )
    changes = compute_compliance_diff(manifest, live=None)
    assert len(changes) == 1
    assert changes[0].after["scope"] == {"manifest_paths": ["pam.yaml"], "node": "NODE_1"}
    assert changes[0].after["state"] == {"last_generated_at": "2026-12-27T00:00:00Z"}


def test_evidence_stream_alert_on_failure_planned() -> None:
    manifest = ContinuousEvidenceStreamManifestV1.model_validate(
        {
            "schema": "continuous-evidence-stream.v1",
            "name": "ces-demo",
            "alert_on_failure": False,
            "entries": [
                {
                    "control_id": "AC-2",
                    "description": "Audit export",
                    "report": "security-audit-report",
                    "evidence_file_prefix": "ac-2",
                }
            ],
        }
    )
    changes = compute_evidence_stream_diff(manifest, live=None)
    assert len(changes) == 1
    assert changes[0].after["alert_on_failure"] is False


def test_vault_shared_folders_validates_but_fails_closed_at_plan() -> None:
    doc = {
        "schema": "keeper-vault.v1",
        "records": [],
        "shared_folders": [
            {"uid_ref": "sf.ops", "title": "Ops", "manager": "keeper_manifest"},
        ],
    }
    manifest = load_vault_manifest(doc)
    assert isinstance(manifest, VaultManifestV1)
    with pytest.raises(CapabilityError, match="Phase 7"):
        compute_vault_diff(manifest, [], manifest_name="demo")


def test_msp_policies_empty_ok_non_empty_fails_closed_at_parse_and_plan() -> None:
    empty_doc = {
        "schema": "msp-environment.v1",
        "name": "msp-empty",
        "policies": {},
        "managed_companies": [],
    }
    manifest = load_msp_manifest(empty_doc)
    assert compute_msp_diff(manifest, []) == []

    with pytest.raises(SchemaError, match="policies"):
        load_msp_manifest(
            {
                "schema": "msp-environment.v1",
                "name": "msp-bad",
                "policies": {"strict_mfa": True},
                "managed_companies": [],
            }
        )

    bypassed = MspManifestV1.model_construct(
        msp_schema="msp-environment.v1",
        name="msp-bad",
        manager=None,
        managed_companies=[],
        policies={"strict_mfa": True},
    )
    with pytest.raises(CapabilityError, match="policies"):
        compute_msp_diff(bypassed, [])

    with pytest.raises(ValidationError):
        MspManifestV1.model_validate(
            {
                "schema": "msp-environment.v1",
                "name": "msp-extra",
                "unknown_key": 1,
            }
        )


def test_secret_scanner_bridge_fields_planned_and_dry_run_mode_enforced() -> None:
    manifest = SecretScannerBridgeManifestV1.model_validate(
        {
            "schema": "secret-scanner-bridge.v1",
            "name": "ss-demo",
            "source": "keeper-ss",
            "findings_file": "findings.sarif",
            "require_liveness_verified": True,
            "ai_triage_min_confidence": 0.9,
            "webhook": {"path": "/hook", "port": 9443},
            "dry_run_mode": True,
            "repos": ["acme/app"],
            "mappings": [
                {
                    "secret_type": "aws_access_key_id",  # pragma: allowlist secret
                    "keeper_uid_ref": "vault.aws",
                    "repositories": ["acme/app"],
                }
            ],
        }
    )
    changes = compute_secret_scanner_diff(manifest, live=None)
    assert len(changes) == 2
    for ch in changes:
        assert ch.after["source"] == "keeper-ss"
        assert ch.after["findings_file"] == "findings.sarif"
        assert ch.after["require_liveness_verified"] is True
        assert ch.after["ai_triage_min_confidence"] == 0.9
        assert ch.after["webhook"]["path"] == "/hook"
        assert ch.after["webhook"]["port"] == 9443
        assert ch.after["dry_run_mode"] is True

    class _NoWriteProvider:
        def __init__(self) -> None:
            self.calls: list[str] = []

        def _get_keeper_params(self) -> Any:
            self.calls.append("get_params")
            return object()

    provider = _NoWriteProvider()
    plan = build_plan("ss-demo", changes, [])
    outcomes = apply_secret_scanner_plan(provider, plan, dry_run=False)
    assert outcomes
    assert all(bool((o.details or {}).get("dry_run")) for o in outcomes)
    assert all(o.keeper_uid == "" for o in outcomes)


def test_spiffe_binding_root_fields_planned_and_nested_extras_rejected() -> None:
    manifest = SpiffeBindingManifestV1.model_validate(
        {
            "schema": "spiffe-binding.v1",
            "name": "spiffe-demo",
            "trust_domain": "acme.test",
            "allowed_audiences": ["keeper-pam"],
            "rules": [
                {
                    "spiffe_id": "spiffe://acme.test/ns/prod/sa/app",
                    "trust_domain": "acme.test",
                    "resources": [{"uid_ref": "pam.db"}],
                }
            ],
        }
    )
    changes = compute_spiffe_diff(manifest, live=None)
    assert len(changes) == 1
    assert changes[0].after["manifest_trust_domain"] == "acme.test"
    assert changes[0].after["allowed_audiences"] == ["keeper-pam"]

    with pytest.raises(ValidationError):
        SpiffeBindingManifestV1.model_validate(
            {
                "schema": "spiffe-binding.v1",
                "name": "spiffe-bad",
                "trust_domain": "acme.test",
                "allowed_audiences": ["keeper-pam"],
                "rules": [
                    {
                        "spiffe_id": "spiffe://acme.test/ns/prod/sa/app",
                        "trust_domain": "acme.test",
                        "resources": [{"uid_ref": "pam.db", "extra_field": 1}],
                    }
                ],
            }
        )


def test_workflow_states_planned_as_explicit_skip_with_zero_dispatch() -> None:
    manifest = WorkflowManifestV1.model_validate(
        {
            "schema": "keeper-workflow.v1",
            "workflows": [{"uid_ref": "wf.prod", "name": "Prod gate"}],
            "states": [
                {
                    "uid_ref": "st.prod",
                    "workflow_uid_ref": "keeper-workflow:workflows:wf.prod",
                    "status": "approved",
                }
            ],
        }
    )
    changes = compute_workflow_diff(manifest, live=None)
    state_changes = [c for c in changes if c.resource_type == "workflow_state"]
    assert len(state_changes) == 1
    st = state_changes[0]
    assert st.kind is ChangeKind.SKIP
    assert st.uid_ref == "st.prod"
    assert st.after["status"] == "approved"
    assert "no workflow-state apply verb" in (st.reason or "")
