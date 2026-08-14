"""Compliance evidence apply tests.

These tests keep compliance-bundle.v1 honest: Commander can generate evidence
reports, but it does not apply compliance policies or own vault attestation
records yet.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml
from click.testing import CliRunner

from keeper_manifest.cli import cmd_bundle
from keeper_manifest.core.cmmc_diff import compute_cmmc_diff
from keeper_manifest.core.compliance_diff import compute_compliance_diff
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.dora_diff import compute_dora_diff
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.evidence_stream_diff import compute_evidence_stream_diff
from keeper_manifest.core.models_cmmc import CmmcProfileManifestV1
from keeper_manifest.core.models_compliance import ComplianceBundleManifestV1
from keeper_manifest.core.models_dora import DoraProfileManifestV1
from keeper_manifest.core.models_evidence_stream import ContinuousEvidenceStreamManifestV1
from keeper_manifest.core.planner import build_plan
from keeper_manifest.providers._commander_handlers.compliance import ComplianceHandler
from keeper_manifest.providers._commander_mixins.compliance import _ComplianceMixin
from keeper_manifest.providers.mock import MockProvider


class _ComplianceProvider(_ComplianceMixin):
    def __init__(self, tmp_path: Path, stdout: str = '[{"score": 92}]') -> None:
        self._apply_manifest_path = str(tmp_path / "manifest.yaml")
        self._stdout = stdout
        self.calls: list[list[str]] = []

    def _run_cmd(self, args: list[str]) -> str:
        self.calls.append(args)
        return self._stdout


def _compliance_manifest(
    tmp_path: Path, *, attestation: bool = False
) -> ComplianceBundleManifestV1:
    doc: dict[str, Any] = {
        "schema": "compliance-bundle.v1",
        "name": "audit-q2",
        "frameworks": ["soc2-type2"],
        "output_dir": str(tmp_path / "evidence"),
        "controls": [
            {
                "control_id": "CC6.1",
                "description": "Security audit score evidence",
                "report": "security-audit",
                "report_args": ["--sanitize-uids"],
                "evidence_file": "cc6/security-audit.json",
            }
        ],
    }
    if attestation:
        doc["attestation_records"] = [
            {
                "uid_ref": "attest.cc6",
                "title": "SOC2 CC6 attestation",
                "evidence_files": ["cc6/security-audit.json"],
            }
        ]
    return ComplianceBundleManifestV1.model_validate(doc)


def _plan_for(manifest: ComplianceBundleManifestV1):
    changes = compute_compliance_diff(manifest, manifest_name=manifest.name)
    return build_plan(manifest.name, changes, [change.uid_ref or "" for change in changes])


def test_compliance_plan_declares_evidence_export_and_attestation_record(tmp_path: Path) -> None:
    manifest = _compliance_manifest(tmp_path, attestation=True)
    changes = compute_compliance_diff(manifest, manifest_name=manifest.name)

    by_type = {change.resource_type: change for change in changes}

    export = by_type["compliance_evidence_export"]
    assert export.kind is ChangeKind.CREATE
    assert export.after["report"] == "security-audit"
    assert export.after["output_dir"] == str(tmp_path / "evidence")
    assert export.after["output_path"].endswith("evidence/cc6/security-audit.json")
    assert export.after["mode"] == "evidence-generation-only"

    attestation = by_type["compliance_attestation_record"]
    assert attestation.after["uid_ref"] == "attest.cc6"
    assert attestation.after["evidence_files"] == ["cc6/security-audit.json"]
    assert attestation.after["mode"] == "vault-reference-only"


def test_mock_apply_compliance_bundle_reports_evidence_generation_mode(tmp_path: Path) -> None:
    manifest = _compliance_manifest(tmp_path)
    outcomes = MockProvider("audit-q2").apply_compliance_m_plan(_plan_for(manifest), dry_run=True)

    assert outcomes[0].action == "create"
    assert outcomes[0].details["family"] == "compliance-bundle.v1"
    assert outcomes[0].details["mode"] == "evidence-generation-only"
    assert outcomes[0].details["report"] == "security-audit"


def test_commander_apply_compliance_dry_run_plans_report_without_running_it(
    tmp_path: Path,
) -> None:
    manifest = _compliance_manifest(tmp_path)
    provider = _ComplianceProvider(tmp_path)

    outcomes = provider.apply_compliance_m_plan(_plan_for(manifest), dry_run=True)

    assert provider.calls == []
    assert outcomes[0].action == "would_generate"
    assert outcomes[0].details["command"] == [
        "security-audit",
        "report",
        "--format",
        "json",
        "--sanitize-uids",
    ]


def test_compliance_handler_dry_run_plans_report_without_running_it(tmp_path: Path) -> None:
    calls: list[list[str]] = []
    manifest = _compliance_manifest(tmp_path)
    handler = ComplianceHandler(
        run_cmd=lambda args: calls.append(args) or "[]",
        apply_manifest_path=str(tmp_path / "manifest.yaml"),
    )

    outcomes = handler.apply_compliance_m_plan(_plan_for(manifest), dry_run=True)

    assert calls == []
    assert outcomes[0].action == "would_generate"
    assert outcomes[0].details["command"] == [
        "security-audit",
        "report",
        "--format",
        "json",
        "--sanitize-uids",
    ]
    assert outcomes[0].details["mode"] == "evidence-generation-only"


def test_commander_apply_compliance_writes_report_evidence_file(tmp_path: Path) -> None:
    manifest = _compliance_manifest(tmp_path)
    provider = _ComplianceProvider(tmp_path)

    outcomes = provider.apply_compliance_m_plan(_plan_for(manifest), dry_run=False)

    evidence_path = tmp_path / "evidence" / "cc6" / "security-audit.json"
    assert provider.calls == [["security-audit", "report", "--format", "json", "--sanitize-uids"]]
    assert outcomes[0].action == "generate"
    assert outcomes[0].details["output_path"] == str(evidence_path)
    payload = json.loads(evidence_path.read_text(encoding="utf-8"))
    assert payload["report"] == "security-audit"
    assert payload["payload"] == [{"score": 92}]
    assert payload["mode"] == "evidence-generation-only"


def test_commander_apply_compliance_updates_manifest_last_generated_state(
    tmp_path: Path,
) -> None:
    manifest_path = tmp_path / "manifest.yaml"
    manifest_path.write_text(
        yaml.safe_dump(
            {
                "schema": "compliance-bundle.v1",
                "name": "audit-q2",
                "state": {"last_generated_at": None},
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    manifest = _compliance_manifest(tmp_path)
    provider = _ComplianceProvider(tmp_path)
    provider._apply_manifest_path = str(manifest_path)

    outcomes = provider.apply_compliance_m_plan(_plan_for(manifest), dry_run=False)

    updated = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    assert updated["state"]["last_generated_at"] == outcomes[0].details["generated_at"]


def test_commander_apply_compliance_attestation_record_fails_before_generation(
    tmp_path: Path,
) -> None:
    manifest = _compliance_manifest(tmp_path, attestation=True)
    provider = _ComplianceProvider(tmp_path)

    with pytest.raises(CapabilityError, match="evidence-generation-only mode"):
        provider.apply_compliance_m_plan(_plan_for(manifest), dry_run=False)

    assert provider.calls == []
    assert not (tmp_path / "evidence" / "cc6" / "security-audit.json").exists()


def test_cmd_bundle_cli_dry_run_lists_controls_without_generating_files(tmp_path: Path) -> None:
    manifest_path = tmp_path / "bundle.yaml"
    manifest_path.write_text(
        yaml.safe_dump(
            {
                "schema": "compliance-bundle.v1",
                "name": "audit-q2",
                "frameworks": ["soc2-type2"],
                "output_dir": str(tmp_path / "evidence"),
                "controls": [
                    {
                        "control_id": "CC6.1",
                        "report": "security-audit",
                        "evidence_file": "cc6/security-audit.json",
                    }
                ],
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    override_dir = tmp_path / "override"

    result = CliRunner().invoke(
        cmd_bundle.cmd_bundle,
        [str(manifest_path), "--dry-run", "--output-dir", str(override_dir)],
        catch_exceptions=False,
    )

    assert result.exit_code == 0
    assert "Compliance bundle: audit-q2" in result.output
    assert "Output: " + str(override_dir) in result.output
    assert "CC6.1        -> cc6/security-audit.json" in result.output
    assert not override_dir.exists()


def test_cmd_bundle_generate_writes_error_status_and_index(tmp_path: Path) -> None:
    data: dict[str, object] = {
        "schema": "compliance-bundle.v1",
        "name": "audit-q2",
        "frameworks": ["soc2-type2"],
        "controls": [
            {
                "control_id": "CC6.1",
                "report": "security-audit",
                "evidence_file": "cc6/security-audit.json",
            },
            {
                "control_id": "CC7.2",
                "report": "risk-report",
                "evidence_file": "cc7/risk.json",
            },
        ],
    }
    progress: list[tuple[str, str, dict[str, object]]] = []

    def runner(report_type: str, extra_args: list[str]) -> dict[str, object]:
        assert extra_args == []
        if report_type == "risk-report":
            return {"error": "cache unavailable"}
        return {"ok": True}

    errors, index_path = cmd_bundle._generate_bundle(
        data,
        str(tmp_path / "evidence"),
        report_runner=runner,
        progress=lambda control_id, evidence_file, evidence: progress.append(
            (control_id, evidence_file, evidence)
        ),
    )

    assert errors == 1
    assert [row[0] for row in progress] == ["CC6.1", "CC7.2"]
    ok_payload = json.loads((tmp_path / "evidence/cc6/security-audit.json").read_text())
    error_payload = json.loads((tmp_path / "evidence/cc7/risk.json").read_text())
    index_payload = json.loads(index_path.read_text())
    assert ok_payload["ok"] is True
    assert ok_payload["_control_id"] == "CC6.1"
    assert error_payload["error"] == "cache unavailable"
    assert index_payload["controls"] == [
        {"control_id": "CC6.1", "evidence_file": "cc6/security-audit.json", "status": "ok"},
        {"control_id": "CC7.2", "evidence_file": "cc7/risk.json", "status": "error"},
    ]


def test_cmd_bundle_rejects_unsafe_evidence_paths(tmp_path: Path) -> None:
    data: dict[str, object] = {
        "schema": "compliance-bundle.v1",
        "name": "bad-bundle",
        "controls": [
            {
                "control_id": "CC6.1",
                "report": "security-audit",
                "evidence_file": "../escape.json",
            }
        ],
    }

    with pytest.raises(ValueError, match="parent traversal"):
        cmd_bundle._generate_bundle(
            data,
            str(tmp_path / "evidence"),
            report_runner=lambda _report, _args: {"ok": True},
        )


def test_cmd_bundle_run_report_alias_and_error_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def ok_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout='{"ok": true}', stderr="")

    monkeypatch.setattr(cmd_bundle.subprocess, "run", ok_run)

    assert cmd_bundle._run_report("security-audit", ["--sanitize-uids"]) == {"ok": True}
    assert calls[0][3:] == [
        "report",
        "security-audit-report",
        "--sanitize-uids",
    ]

    def bad_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(cmd, 6, stdout="", stderr="stderr" * 50)

    monkeypatch.setattr(cmd_bundle.subprocess, "run", bad_run)

    error = cmd_bundle._run_report("vault-health", [])
    assert error["error"] == "report exit 6"
    assert error["stderr"] == ("stderr" * 50)[: cmd_bundle.REPORT_STDERR_PREVIEW_CHARS]


def test_evidence_stream_is_scheduled_export_not_live_stream(tmp_path: Path) -> None:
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
    changes = compute_evidence_stream_diff(manifest, manifest_name=manifest.name)
    plan = build_plan(manifest.name, changes, [change.uid_ref or "" for change in changes])
    provider = _ComplianceProvider(tmp_path)

    dry_run = provider.apply_evidence_stream_plan(plan, dry_run=True)
    assert dry_run[0].action == "would_schedule"
    assert dry_run[0].details["mode"] == "scheduled-evidence-export"

    with pytest.raises(CapabilityError, match="scheduled evidence export"):
        provider.apply_evidence_stream_plan(plan, dry_run=False)


def test_dora_mapping_diff_uses_article_and_paragraph_identity() -> None:
    manifest = DoraProfileManifestV1.model_validate(
        {
            "schema": "dora-profile.v1",
            "name": "bank-dora",
            "controls": [
                {
                    "article": "art-9",
                    "paragraph": "4.a",
                    "control_description": "Privileged access controls",
                    "status": "satisfied",
                    "evidence_types": ["compliance_report"],
                }
            ],
        }
    )

    changes = compute_dora_diff(manifest, manifest_name=manifest.name)

    assert changes[0].uid_ref == "art-9.4.a"
    assert changes[0].resource_type == "dora_mapping_report"


def test_cmmc_mapping_apply_is_report_only(tmp_path: Path) -> None:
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
    changes = compute_cmmc_diff(manifest, manifest_name=manifest.name)
    plan = build_plan(manifest.name, changes, [change.uid_ref or "" for change in changes])

    mock_outcomes = MockProvider("dod-cmmc").apply_cmmc_plan(plan, dry_run=True)
    assert mock_outcomes[0].details["mode"] == "mapping-report-only"
    assert mock_outcomes[0].details["policy_apply_supported"] is False

    provider = _ComplianceProvider(tmp_path)
    dry_run = provider.apply_cmmc_plan(plan, dry_run=True)
    assert dry_run[0].action == "would_generate_mapping_report"
    assert dry_run[0].details["policy_apply_supported"] is False
    with pytest.raises(CapabilityError, match="no CMMC policy apply verb"):
        provider.apply_cmmc_plan(plan, dry_run=False)


def test_dora_mapping_apply_is_evidence_export_only(tmp_path: Path) -> None:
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
    changes = compute_dora_diff(manifest, manifest_name=manifest.name)
    plan = build_plan(manifest.name, changes, [change.uid_ref or "" for change in changes])

    mock_outcomes = MockProvider("bank-dora").apply_dora_plan(plan, dry_run=True)
    assert mock_outcomes[0].details["mode"] == "mapping-report-only"
    assert mock_outcomes[0].details["policy_apply_supported"] is False

    provider = _ComplianceProvider(tmp_path)
    dry_run = provider.apply_dora_plan(plan, dry_run=True)
    assert dry_run[0].action == "would_generate_mapping_report"
    assert dry_run[0].details["policy_apply_supported"] is False
    with pytest.raises(CapabilityError, match="no DORA policy apply verb"):
        provider.apply_dora_plan(plan, dry_run=False)


def test_bundle_report_runner_accepts_security_audit_alias(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []

    class _Result:
        returncode = 0
        stdout = "{}"
        stderr = ""

    def fake_run(cmd: list[str], **_: Any) -> _Result:
        calls.append(cmd)
        return _Result()

    monkeypatch.setattr(cmd_bundle.subprocess, "run", fake_run)

    assert cmd_bundle._run_report("security-audit", []) == {}
    assert calls[0][-1] == "security-audit-report"


def test_risk_report_wrapper_uses_commander_security_benchmarks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import keeper_manifest.cli._report.runner as keeper_runner
    from keeper_manifest.cli._report.risk import run_risk_report

    calls: list[list[str]] = []

    def fake_batch(argv: list[str], **_: Any) -> str:
        calls.append(argv)
        return '[{"id": "MASTER_PASSWORD_STRONG", "status": "GOOD"}]'

    monkeypatch.setattr(keeper_runner, "run_keeper_batch", fake_batch)

    payload = run_risk_report(description=True, quiet=False, sanitize_uids=False)

    assert calls == [
        ["risk-management", "security-benchmarks-get", "--format", "json", "--description"]
    ]
    assert payload["command"] == "risk-report"
    assert payload["rows"][0]["id"] == "MASTER_PASSWORD_STRONG"


def test_commander_apply_compliance_conflict_framework_and_noop_rows(tmp_path: Path) -> None:
    provider = _ComplianceProvider(tmp_path)
    plan = build_plan(
        "audit-q2",
        [
            Change(
                kind=ChangeKind.CONFLICT,
                uid_ref="control.blocked",
                resource_type="compliance_evidence_export",
                title="Blocked",
                reason="duplicate evidence target",
            ),
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="framework.soc2",
                resource_type="compliance_framework",
                title="SOC2",
                after={"framework": "soc2-type2"},
            ),
            Change(
                kind=ChangeKind.SKIP,
                uid_ref="compliance.note",
                resource_type="compliance_note",
                title="Note",
            ),
        ],
        ["control.blocked", "framework.soc2", "compliance.note"],
    )

    outcomes = provider.apply_compliance_m_plan(plan, dry_run=True)
    by_action = {outcome.action: outcome for outcome in outcomes}

    assert set(by_action) == {"conflict", "reference", "noop"}
    assert by_action["conflict"].details == {"reason": "duplicate evidence target"}
    assert by_action["reference"].details["framework"] == "soc2-type2"
    assert by_action["noop"].details == {
        "dry_run": True,
        "family": "compliance-bundle.v1",
        "skipped": "skip",
    }


def test_commander_apply_compliance_rejects_bad_report_and_evidence_paths(
    tmp_path: Path,
) -> None:
    provider = _ComplianceProvider(tmp_path)

    def _single_evidence_plan(payload: dict[str, Any]):
        return build_plan(
            "audit-q2",
            [
                Change(
                    kind=ChangeKind.CREATE,
                    uid_ref="control.cc6",
                    resource_type="compliance_evidence_export",
                    title="CC6",
                    after=payload,
                )
            ],
            ["control.cc6"],
        )

    with pytest.raises(CapabilityError, match="unsupported compliance report"):
        provider.apply_compliance_m_plan(
            _single_evidence_plan({"report": "not-a-report", "evidence_file": "cc6.json"}),
            dry_run=True,
        )

    with pytest.raises(CapabilityError, match="missing evidence_file"):
        provider.apply_compliance_m_plan(
            _single_evidence_plan({"report": "security-audit"}),
            dry_run=True,
        )

    with pytest.raises(CapabilityError, match="NUL byte"):
        provider.apply_compliance_m_plan(
            _single_evidence_plan({"report": "security-audit", "evidence_file": "bad\x00.json"}),
            dry_run=True,
        )


def test_commander_apply_compliance_json_state_update_and_invalid_state(
    tmp_path: Path,
) -> None:
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(
        json.dumps(
            {
                "schema": "compliance-bundle.v1",
                "name": "audit-q2",
                "state": {},
            }
        ),
        encoding="utf-8",
    )
    manifest = _compliance_manifest(tmp_path)
    provider = _ComplianceProvider(tmp_path, stdout="plain text report")
    provider._apply_manifest_path = str(manifest_path)

    outcomes = provider.apply_compliance_m_plan(_plan_for(manifest), dry_run=False)

    assert outcomes[0].action == "generate"
    assert outcomes[0].details["state_update_path"] == str(manifest_path)
    updated = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert updated["state"]["last_generated_at"] == outcomes[0].details["generated_at"]
    evidence_path = tmp_path / "evidence" / "cc6" / "security-audit.json"
    assert json.loads(evidence_path.read_text(encoding="utf-8"))["payload"] == {
        "raw": "plain text report"
    }

    bad_manifest = tmp_path / "bad-state.yaml"
    bad_manifest.write_text(
        yaml.safe_dump({"schema": "compliance-bundle.v1", "name": "audit-q2", "state": "bad"}),
        encoding="utf-8",
    )
    provider = _ComplianceProvider(tmp_path)
    provider._apply_manifest_path = str(bad_manifest)

    with pytest.raises(CapabilityError, match="state is not an object"):
        provider.apply_compliance_m_plan(_plan_for(manifest), dry_run=False)


def test_evidence_stream_and_mapping_report_conflict_noop_paths(tmp_path: Path) -> None:
    provider = _ComplianceProvider(tmp_path)
    evidence_plan = build_plan(
        "soc2-daily",
        [
            Change(
                kind=ChangeKind.CONFLICT,
                uid_ref="stream.blocked",
                resource_type="evidence_export_schedule",
                title="Blocked",
                reason="duplicate schedule",
            ),
            Change(
                kind=ChangeKind.SKIP,
                uid_ref="stream.note",
                resource_type="evidence_note",
                title="Note",
            ),
        ],
        ["stream.blocked", "stream.note"],
    )
    cmmc_plan = build_plan(
        "dod-cmmc",
        [
            Change(
                kind=ChangeKind.CONFLICT,
                uid_ref="cmmc.blocked",
                resource_type="cmmc_mapping_report",
                title="Blocked",
                reason="duplicate practice",
            )
        ],
        ["cmmc.blocked"],
    )

    evidence_outcomes = provider.apply_evidence_stream_plan(evidence_plan, dry_run=True)
    cmmc_outcomes = provider.apply_cmmc_plan(cmmc_plan, dry_run=True)

    assert [outcome.action for outcome in evidence_outcomes] == ["conflict", "noop"]
    assert evidence_outcomes[0].details == {"reason": "duplicate schedule"}
    assert evidence_outcomes[1].details == {
        "dry_run": True,
        "family": "continuous-evidence-stream.v1",
        "skipped": "skip",
    }
    assert cmmc_outcomes[0].action == "conflict"
    assert cmmc_outcomes[0].details == {"reason": "duplicate practice"}


def test_commander_apply_compliance_dry_run_attestation_and_report_aliases(
    tmp_path: Path,
) -> None:
    provider = _ComplianceProvider(tmp_path)
    provider._apply_manifest_path = None
    plan = build_plan(
        "audit-q2",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="control.compliance",
                resource_type="compliance_evidence_export",
                title="Compliance",
                after={
                    "report": "compliance-report",
                    "evidence_file": "compliance.json",
                },
            ),
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="control.password",
                resource_type="compliance_evidence_export",
                title="Passwords",
                after={
                    "report": "password-report",
                    "evidence_file": "passwords.json",
                },
            ),
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="control.risk",
                resource_type="compliance_evidence_export",
                title="Risk",
                after={"report": "risk-report", "evidence_file": "risk.json"},
            ),
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="attest.cc6",
                resource_type="compliance_attestation_record",
                title="Attestation",
                after={"uid_ref": "attest.cc6"},
            ),
        ],
        ["control.compliance", "control.password", "control.risk", "attest.cc6"],
    )

    outcomes = provider.apply_compliance_m_plan(plan, dry_run=True)

    assert [outcome.action for outcome in outcomes] == [
        "would_generate",
        "would_generate",
        "would_generate",
        "would_store_attestation_ref",
    ]
    assert outcomes[0].details["command"] == ["compliance", "report", "--format", "json"]
    assert outcomes[1].details["command"] == ["password-report", "--format", "json"]
    assert outcomes[2].details["command"] == [
        "risk-management",
        "security-benchmarks-get",
        "--format",
        "json",
    ]
    assert outcomes[3].details["mode"] == "vault-reference-only"


def test_commander_apply_compliance_rejects_absolute_and_parent_evidence_paths(
    tmp_path: Path,
) -> None:
    provider = _ComplianceProvider(tmp_path)

    def _plan(evidence_file: str):
        return build_plan(
            "audit-q2",
            [
                Change(
                    kind=ChangeKind.CREATE,
                    uid_ref="control.bad-path",
                    resource_type="compliance_evidence_export",
                    title="Bad path",
                    after={"report": "security-audit", "evidence_file": evidence_file},
                )
            ],
            ["control.bad-path"],
        )

    with pytest.raises(CapabilityError, match="unsafe evidence_file"):
        provider.apply_compliance_m_plan(_plan(str(tmp_path / "escape.json")), dry_run=True)

    with pytest.raises(CapabilityError, match="unsafe evidence_file"):
        provider.apply_compliance_m_plan(_plan("cc6/../escape.json"), dry_run=True)


def test_commander_apply_compliance_rejects_symlink_escape(
    tmp_path: Path,
) -> None:
    output_dir = tmp_path / "evidence"
    outside_dir = tmp_path / "outside"
    output_dir.mkdir()
    outside_dir.mkdir()
    (output_dir / "linked").symlink_to(outside_dir, target_is_directory=True)
    provider = _ComplianceProvider(tmp_path)
    plan = build_plan(
        "audit-q2",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="control.symlink",
                resource_type="compliance_evidence_export",
                title="Symlink",
                after={
                    "report": "security-audit",
                    "output_dir": str(output_dir),
                    "evidence_file": "linked/escape.json",
                },
            )
        ],
        ["control.symlink"],
    )

    with pytest.raises(CapabilityError, match="resolved path escapes output_dir"):
        provider.apply_compliance_m_plan(plan, dry_run=True)


def test_commander_apply_compliance_empty_report_and_state_update_edges(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest_path = tmp_path / "manifest.yaml"
    manifest_path.write_text(
        yaml.safe_dump({"schema": "compliance-bundle.v1", "name": "audit-q2"}),
        encoding="utf-8",
    )
    manifest = _compliance_manifest(tmp_path)
    provider = _ComplianceProvider(tmp_path, stdout="")
    provider._apply_manifest_path = str(manifest_path)

    outcomes = provider.apply_compliance_m_plan(_plan_for(manifest), dry_run=False)

    updated = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    evidence_path = tmp_path / "evidence" / "cc6" / "security-audit.json"
    evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
    assert updated["state"]["last_generated_at"] == outcomes[0].details["generated_at"]
    assert evidence["payload"] is None

    provider = _ComplianceProvider(tmp_path, stdout="")
    provider._apply_manifest_path = None
    monkeypatch.chdir(tmp_path)
    outcomes = provider.apply_compliance_m_plan(_plan_for(manifest), dry_run=False)
    assert "state_update_path" not in outcomes[0].details


def test_commander_apply_compliance_manifest_state_update_failures(
    tmp_path: Path,
) -> None:
    manifest = _compliance_manifest(tmp_path)

    bad_yaml = tmp_path / "bad.yaml"
    bad_yaml.write_text("state: [unterminated", encoding="utf-8")
    provider = _ComplianceProvider(tmp_path)
    provider._apply_manifest_path = str(bad_yaml)
    with pytest.raises(CapabilityError, match="could not update compliance-bundle state"):
        provider.apply_compliance_m_plan(_plan_for(manifest), dry_run=False)

    list_root = tmp_path / "list-root.yaml"
    list_root.write_text("- not\n- object\n", encoding="utf-8")
    provider = _ComplianceProvider(tmp_path)
    provider._apply_manifest_path = str(list_root)
    with pytest.raises(CapabilityError, match="manifest root is not an object"):
        provider.apply_compliance_m_plan(_plan_for(manifest), dry_run=False)
