from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from keeper_manifest.core.cmmc_diff import compute_cmmc_diff
from keeper_manifest.core.compliance_diff import compute_compliance_diff
from keeper_manifest.core.dora_diff import compute_dora_diff
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.evidence_stream_diff import compute_evidence_stream_diff
from keeper_manifest.core.models_cmmc import CmmcProfileManifestV1
from keeper_manifest.core.models_compliance import ComplianceBundleManifestV1
from keeper_manifest.core.models_dora import DoraProfileManifestV1
from keeper_manifest.core.models_evidence_stream import ContinuousEvidenceStreamManifestV1
from keeper_manifest.core.planner import Plan, build_plan
from keeper_manifest.providers._commander_mixins.compliance import _ComplianceMixin


class _ComplianceProvider(_ComplianceMixin):
    def __init__(self, tmp_path: Path) -> None:
        self._apply_manifest_path = str(tmp_path / "manifest.yaml")

    def _run_cmd(self, args: list[str]) -> str:  # noqa: ARG002
        return "{}"


def _plan(manifest_name: str, changes: list[Any]) -> Plan:
    return build_plan(manifest_name, changes, [change.uid_ref or "" for change in changes])


def _cmmc_plan() -> Plan:
    manifest = CmmcProfileManifestV1.model_validate(
        {
            "schema": "cmmc-profile.v1",
            "name": "dod-cmmc",
            "target_level": "level-2",
            "controls": [
                {
                    "practice_id": "3.1.1",
                    "domain": "AC",
                    "description": "Limit system access to authorized users",
                    "status": "met",
                    "keeper_resources": ["pam.prod-admin"],
                    "evidence_artifacts": ["config_snapshot"],
                }
            ],
        }
    )
    return _plan(manifest.name, compute_cmmc_diff(manifest, manifest_name=manifest.name))


def _dora_plan() -> Plan:
    manifest = DoraProfileManifestV1.model_validate(
        {
            "schema": "dora-profile.v1",
            "name": "bank-dora",
            "controls": [
                {
                    "article": "art-12",
                    "paragraph": "1",
                    "control_description": "Recovery evidence",
                    "status": "satisfied",
                    "evidence_types": ["rotation_log"],
                }
            ],
        }
    )
    return _plan(manifest.name, compute_dora_diff(manifest, manifest_name=manifest.name))


def _evidence_stream_plan(tmp_path: Path) -> Plan:
    manifest = ContinuousEvidenceStreamManifestV1.model_validate(
        {
            "schema": "continuous-evidence-stream.v1",
            "name": "soc2-daily",
            "frameworks": ["soc2-type2"],
            "schedule": "daily",
            "storage": {"local_path": str(tmp_path / "evidence")},
            "entries": [
                {
                    "control_id": "CC6.1",
                    "description": "Daily security score",
                    "report": "risk-report",
                    "evidence_file_prefix": "cc6-risk",
                }
            ],
        }
    )
    return _plan(
        manifest.name,
        compute_evidence_stream_diff(manifest, manifest_name=manifest.name),
    )


def _compliance_bundle_plan(tmp_path: Path) -> Plan:
    manifest = ComplianceBundleManifestV1.model_validate(
        {
            "schema": "compliance-bundle.v1",
            "name": "audit-q2",
            "frameworks": ["soc2-type2"],
            "output_dir": str(tmp_path / "evidence"),
            "controls": [
                {
                    "control_id": "CC6.1",
                    "description": "Security audit evidence",
                    "report": "security-audit",
                    "evidence_file": "cc6/security-audit.json",
                }
            ],
            "attestation_records": [
                {
                    "uid_ref": "attest.cc6",
                    "title": "SOC2 CC6 attestation",
                    "evidence_files": ["cc6/security-audit.json"],
                }
            ],
        }
    )
    return _plan(manifest.name, compute_compliance_diff(manifest, manifest_name=manifest.name))


def test_cmmc_dry_run_returns_report(tmp_path: Path) -> None:
    outcomes = _ComplianceProvider(tmp_path).apply_cmmc_plan(_cmmc_plan(), dry_run=True)

    assert outcomes[0].action == "would_generate_mapping_report"
    assert outcomes[0].details["mode"] == "mapping-report-only"


def test_cmmc_apply_raises_capability_error(tmp_path: Path) -> None:
    with pytest.raises(CapabilityError) as exc_info:
        _ComplianceProvider(tmp_path).apply_cmmc_plan(_cmmc_plan(), dry_run=False)

    assert "mapping-report-only" in exc_info.value.reason
    assert "CMMC policy apply verb" in exc_info.value.reason


def test_dora_dry_run_returns_report(tmp_path: Path) -> None:
    outcomes = _ComplianceProvider(tmp_path).apply_dora_plan(_dora_plan(), dry_run=True)

    assert outcomes[0].action == "would_generate_mapping_report"
    assert outcomes[0].details["mode"] == "mapping-report-only"


def test_dora_apply_raises_capability_error(tmp_path: Path) -> None:
    with pytest.raises(CapabilityError) as exc_info:
        _ComplianceProvider(tmp_path).apply_dora_plan(_dora_plan(), dry_run=False)

    assert "mapping-report-only" in exc_info.value.reason
    assert "DORA policy apply verb" in exc_info.value.reason


def test_evidence_stream_dry_run_returns_report(tmp_path: Path) -> None:
    outcomes = _ComplianceProvider(tmp_path).apply_evidence_stream_plan(
        _evidence_stream_plan(tmp_path),
        dry_run=True,
    )

    assert outcomes[0].action == "would_schedule"
    assert outcomes[0].details["mode"] == "scheduled-evidence-export"


def test_evidence_stream_apply_raises_capability_error(tmp_path: Path) -> None:
    with pytest.raises(CapabilityError) as exc_info:
        _ComplianceProvider(tmp_path).apply_evidence_stream_plan(
            _evidence_stream_plan(tmp_path),
            dry_run=False,
        )

    assert "scheduled evidence export" in exc_info.value.reason
    assert "no scheduler or streaming apply verb" in exc_info.value.reason


def test_compliance_bundle_dry_run_returns_report(tmp_path: Path) -> None:
    outcomes = _ComplianceProvider(tmp_path).apply_compliance_m_plan(
        _compliance_bundle_plan(tmp_path),
        dry_run=True,
    )

    assert outcomes[0].action == "would_generate"
    assert outcomes[0].details["mode"] == "evidence-generation-only"


def test_compliance_bundle_apply_raises_capability_error(tmp_path: Path) -> None:
    with pytest.raises(CapabilityError) as exc_info:
        _ComplianceProvider(tmp_path).apply_compliance_m_plan(
            _compliance_bundle_plan(tmp_path),
            dry_run=False,
        )

    assert "attestation vault record apply" in exc_info.value.reason
    assert "evidence-generation-only" in exc_info.value.reason
