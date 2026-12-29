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


@pytest.mark.parametrize(
    ("first", "second", "error_match"),
    [
        ("AC-2.json", "ac-2.json", "collides"),
        ("Sub/report.json", "sub/REPORT.json", "collides"),
        ("report.json", "\uff52\uff45\uff50\uff4f\uff52\uff54.json", "collides"),
        ("sub/./a.json", "sub/a.json", "collides"),
        ("AC-2.json", "BUNDLE-INDEX.JSON", "bundle-index.json"),
    ],
)
def test_cmd_bundle_rejects_normalized_cross_entry_collisions_before_running(
    tmp_path: Path, first: str, second: str, error_match: str
) -> None:
    out_dir = tmp_path / "evidence"
    runs: list[str] = []
    data: dict[str, object] = {
        "schema": "compliance-bundle.v1",
        "name": "colliding-bundle",
        "controls": [
            {"control_id": "C1", "report": "security-audit", "evidence_file": first},
            {"control_id": "C2", "report": "risk-report", "evidence_file": second},
        ],
    }

    with pytest.raises(ValueError, match=error_match):
        cmd_bundle._generate_bundle(
            data,
            str(out_dir),
            report_runner=lambda report, _args: runs.append(report) or {"ok": True},
        )
    assert runs == []
    assert not out_dir.exists()


def test_cmd_bundle_allows_distinct_evidence_names(tmp_path: Path) -> None:
    out_dir = tmp_path / "evidence-ok"
    data: dict[str, object] = {
        "schema": "compliance-bundle.v1",
        "name": "distinct-bundle",
        "controls": [
            {"control_id": "C1", "report": "security-audit", "evidence_file": "ac-2.json"},
            {"control_id": "C2", "report": "risk-report", "evidence_file": "ac-3.json"},
        ],
    }
    errors, index_path = cmd_bundle._generate_bundle(
        data,
        str(out_dir),
        report_runner=lambda report, _args: {"report": report},
    )
    assert errors == 0
    assert (out_dir / "ac-2.json").is_file()
    assert (out_dir / "ac-3.json").is_file()
    assert index_path.is_file()


def test_cmd_bundle_run_report_alias_and_error_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def ok_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout='{"ok": true}', stderr="")

    monkeypatch.setattr(cmd_bundle.subprocess, "run", ok_run)

    assert cmd_bundle._run_report("security-audit", ["--sanitize-uids"]) == {"ok": True}
    assert calls[0][1:4] == ["-I", "-P", "-m"]
    assert calls[0][5:] == [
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


def test_a2_01_evidence_stream_webhook_uses_valid_audit_alert_and_recipient_verbs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from types import SimpleNamespace

    from keepercommander.commands.audit_alerts import (
        AuditAlertAdd,
        AuditAlertEdit,
        AuditAlertRecipients,
        AuditSettingMixin,
    )

    add_parser = AuditAlertAdd().get_parser()
    edit_parser = AuditAlertEdit().get_parser()
    recipient_parser = AuditAlertRecipients().get_parser()

    provider = _ComplianceProvider(tmp_path, stdout="1")
    provider._get_keeper_params = lambda: SimpleNamespace(  # type: ignore[attr-defined]
        enterprise={},
        license={"enterprise_id": 1},
        user="audit-user",
    )
    monkeypatch.setattr(
        AuditSettingMixin,
        "load_settings",
        staticmethod(
            lambda _params, reload=False: {
                "AuditAlertFilter": [{"id": 1, "name": "CC6 Stream"}] if provider.calls else []
            }
        ),
    )
    monkeypatch.setattr(
        AuditSettingMixin,
        "invalidate_alerts",
        staticmethod(lambda: None),
    )
    monkeypatch.setattr(
        AuditSettingMixin,
        "get_alert_configuration",
        staticmethod(
            lambda _params, target: {
                "id": 1,
                "name": "CC6 Stream",
                "filter": {},
                "recipients": [
                    {
                        "id": 1,
                        "name": "CC6 Stream-webhook",
                        "webhook": {"url": "https://old.example.test/hook"},
                    }
                ],
            }
        ),
    )
    webhook_url = "https://siem.example.test/hooks/evidence"
    create_plan = build_plan(
        "soc2-stream",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="stream.cc6",
                resource_type="evidence_export_schedule",
                title="CC6 Stream",
                after={
                    "title": "CC6 Stream",
                    "report": "security-audit",
                    "schedule": "daily",
                    "webhook_url": webhook_url,
                },
            )
        ],
        ["stream.cc6"],
    )
    outcomes = provider.apply_evidence_stream_plan(create_plan, dry_run=False)
    assert outcomes[0].action == "create"
    assert len(provider.calls) == 2

    create_argv, create_recipient_argv = provider.calls
    assert create_argv[:2] == ["audit-alert", "add"]
    assert "--webhook" not in create_argv
    parsed_add = add_parser.parse_args(create_argv[2:])
    assert parsed_add.name == "CC6 Stream"

    assert create_recipient_argv[:2] == ["audit-alert", "recipient"]
    parsed_recip = recipient_parser.parse_args(create_recipient_argv[2:])
    assert parsed_recip.target == "1"
    assert parsed_recip.action == "add"
    assert parsed_recip.webhook == webhook_url

    provider.calls.clear()
    update_plan = build_plan(
        "soc2-stream",
        [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="stream.cc6",
                resource_type="evidence_export_schedule",
                title="CC6 Stream",
                keeper_uid="1",
                before={"title": "CC6 Stream", "webhook_url": "https://old.example.test/hook"},
                after={
                    "title": "CC6 Stream",
                    "report": "security-audit",
                    "schedule": "daily",
                    "webhook_url": webhook_url,
                },
            )
        ],
        ["stream.cc6"],
    )
    update_outcomes = provider.apply_evidence_stream_plan(update_plan, dry_run=False)
    assert update_outcomes[0].action == "update"
    assert len(provider.calls) == 2
    edit_argv, update_recipient_argv = provider.calls
    assert edit_argv[:2] == ["audit-alert", "edit"]
    assert "--webhook" not in edit_argv
    parsed_edit = edit_parser.parse_args(edit_argv[2:])
    assert parsed_edit.target == "1"
    parsed_update_recip = recipient_parser.parse_args(update_recipient_argv[2:])
    assert parsed_update_recip.target == "1"
    assert parsed_update_recip.action == "edit"
    assert parsed_update_recip.webhook == webhook_url


def test_c1b_04_evidence_stream_webhook_update_reconciles_owned_recipient_against_pinned_sdk(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import copy
    from types import SimpleNamespace

    from keepercommander.commands import audit_alerts

    from keeper_manifest.providers._commander_handlers.compliance import ComplianceHandler

    alert_name = "SOC2 Evidence Alert"
    old_url = "https://old.example.test/hooks/soc2"
    new_url_1 = "https://new1.example.test/hooks/soc2"
    new_url_2 = "https://new2.example.test/hooks/soc2"
    unrelated_hook = "https://splunk.example.test/hec/custom"

    state: dict[str, Any] = {
        "id": 1,
        "name": alert_name,
        "filter": {},
        "recipients": [
            {"id": 1, "name": f"{alert_name}-webhook", "webhook": {"url": old_url}},
            {"id": 2, "name": "secops-email", "email": "secops@example.test"},
            {"id": 3, "name": "splunk-custom-hook", "webhook": {"url": unrelated_hook}},
        ],
    }
    calls: list[list[str]] = []
    put_settings_calls: list[dict[str, Any]] = []

    def _communicate(_params: Any, rq: dict[str, Any]) -> dict[str, str]:
        if rq.get("command") == "put_enterprise_setting" and rq.get("type") == "AuditAlertFilter":
            put_settings_calls.append(copy.deepcopy(rq["settings"]))
            state.clear()
            state.update(copy.deepcopy(rq["settings"]))
        return {"result": "success"}

    def _get_alert_cfg(_params: Any, target: str) -> dict[str, Any]:
        if target in {str(state.get("id")), state.get("name")}:
            return copy.deepcopy(state)
        raise Exception(f'Alert with name "{target}" not found')

    def _run_pinned_cli(args: list[str]) -> str:
        calls.append(list(args))
        cmd_cls = {
            "add": audit_alerts.AuditAlertAdd,
            "edit": audit_alerts.AuditAlertEdit,
            "recipient": audit_alerts.AuditAlertRecipients,
        }[args[1]]
        cmd = cmd_cls()
        parsed = vars(cmd.get_parser().parse_args(args[2:]))
        cmd.execute(SimpleNamespace(enterprise={}), **parsed)
        return ""

    monkeypatch.setattr(
        audit_alerts.AuditSettingMixin,
        "get_alert_configuration",
        staticmethod(_get_alert_cfg),
    )
    monkeypatch.setattr(
        audit_alerts.AuditSettingMixin,
        "invalidate_alerts",
        staticmethod(lambda: None),
    )
    monkeypatch.setattr(audit_alerts.AuditAlertView, "execute", lambda *_a, **_k: None)
    monkeypatch.setattr(audit_alerts.api, "communicate", _communicate)

    handler = ComplianceHandler(run_cmd=_run_pinned_cli, apply_manifest_path=None)

    # (a) & (b): In-place edit updates URL, removes old URL, does not grow across repeated UPDATEs,
    # and keeps unrelated email + unrelated named webhook 100% intact.
    for prev_url, target_url in ((old_url, new_url_1), (new_url_1, new_url_2)):
        calls.clear()
        plan = build_plan(
            "soc2-stream",
            [
                Change(
                    kind=ChangeKind.UPDATE,
                    uid_ref="stream.soc2",
                    resource_type="evidence_export_schedule",
                    title=alert_name,
                    keeper_uid="1",
                    before={"title": alert_name, "webhook_url": prev_url},
                    after={"title": alert_name, "webhook_url": target_url},
                )
            ],
            ["stream.soc2"],
        )
        outcomes = handler.apply_evidence_stream_plan(plan, dry_run=False)
        assert outcomes[0].action == "update"
        assert calls[-1][3] == "edit"
        assert len(state["recipients"]) == 3
        by_name = {r["name"]: r for r in state["recipients"]}
        assert by_name[f"{alert_name}-webhook"]["id"] == 1
        assert by_name[f"{alert_name}-webhook"]["webhook"]["url"] == target_url
        assert by_name["secops-email"] == {
            "id": 2,
            "name": "secops-email",
            "email": "secops@example.test",
        }
        assert by_name["splunk-custom-hook"]["webhook"]["url"] == unrelated_hook
        all_urls = [r.get("webhook", {}).get("url") for r in state["recipients"] if "webhook" in r]
        assert prev_url not in all_urls

    # (c): Alert rename ("SOC2 Evidence Alert" -> "Renamed Evidence Alert") renames owned recipient in place.
    renamed_alert = "Renamed Evidence Alert"
    renamed_url = "https://renamed.example.test/hooks/soc2"
    calls.clear()
    rename_plan = build_plan(
        "soc2-stream",
        [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="stream.soc2",
                resource_type="evidence_export_schedule",
                title=renamed_alert,
                keeper_uid="1",
                before={"title": alert_name, "webhook_url": new_url_2},
                after={"title": renamed_alert, "webhook_url": renamed_url},
            )
        ],
        ["stream.soc2"],
    )
    handler.apply_evidence_stream_plan(rename_plan, dry_run=False)
    assert state["name"] == renamed_alert
    assert calls[-1][3] == "edit"
    assert len(state["recipients"]) == 3
    by_name_after_rename = {r["name"]: r for r in state["recipients"]}
    assert f"{alert_name}-webhook" not in by_name_after_rename
    assert by_name_after_rename[f"{renamed_alert}-webhook"]["webhook"]["url"] == renamed_url

    # (d): Existing alert with 0 managed webhook recipients adds f"{name}-webhook" cleanly on UPDATE.
    state.clear()
    state.update(
        {
            "id": 9,
            "name": "NoHookYet",
            "filter": {},
            "recipients": [{"id": 2, "name": "secops-email", "email": "secops@example.test"}],
        }
    )
    calls.clear()
    zero_hook_plan = build_plan(
        "soc2-stream",
        [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="stream.nohook",
                resource_type="evidence_export_schedule",
                title="NoHookYet",
                keeper_uid="9",
                before={"title": "NoHookYet"},
                after={"title": "NoHookYet", "webhook_url": new_url_1},
            )
        ],
        ["stream.nohook"],
    )
    handler.apply_evidence_stream_plan(zero_hook_plan, dry_run=False)
    assert calls[-1][3] == "add"
    assert len(state["recipients"]) == 2
    by_name_added = {r["name"]: r for r in state["recipients"]}
    assert by_name_added["NoHookYet-webhook"]["webhook"]["url"] == new_url_1
    assert by_name_added["secops-email"]["email"] == "secops@example.test"

    # (e): Ambiguous state (2 recipients with owned webhook name) fails closed BEFORE AuditAlertEdit.
    state.clear()
    state.update(
        {
            "id": 10,
            "name": "AmbiguousAlert",
            "filter": {},
            "recipients": [
                {"id": 1, "name": "AmbiguousAlert-webhook", "webhook": {"url": old_url}},
                {"id": 2, "name": "AmbiguousAlert-webhook", "webhook": {"url": new_url_1}},
            ],
        }
    )
    calls.clear()
    put_settings_calls.clear()
    ambiguous_plan = build_plan(
        "soc2-stream",
        [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="stream.ambig",
                resource_type="evidence_export_schedule",
                title="AmbiguousAlert",
                keeper_uid="10",
                before={"title": "AmbiguousAlert", "webhook_url": old_url},
                after={"title": "AmbiguousAlert", "webhook_url": new_url_2},
            )
        ],
        ["stream.ambig"],
    )
    with pytest.raises(CapabilityError, match="ambiguous|multiple|duplicate"):
        handler.apply_evidence_stream_plan(ambiguous_plan, dry_run=False)
    assert calls == []
    assert put_settings_calls == []


def _install_pinned_audit_alert_api(
    monkeypatch: pytest.MonkeyPatch,
    *,
    alerts: list[dict[str, Any]],
    expected_params: Any | None = None,
    writes: list[dict[str, Any]],
    fail_get_setting: Exception | None = None,
) -> Any:
    import copy

    from keepercommander.commands import audit_alerts

    def _communicate(p: Any, request: dict[str, Any]) -> dict[str, Any]:
        if expected_params is not None:
            assert p is expected_params, "Only the real provider session may reach communicate()"
        command = request["command"]
        if command == "get_audit_event_dimensions":
            return {"dimensions": {"audit_event_type": []}}
        if command == "get_enterprise_setting":
            if fail_get_setting is not None:
                raise fail_get_setting
            return {"AuditAlertFilter": copy.deepcopy(alerts)}
        if command == "put_enterprise_setting":
            writes.append(copy.deepcopy(request))
            updated = copy.deepcopy(request["settings"])
            for idx, existing in enumerate(alerts):
                if existing.get("id") == updated.get("id"):
                    alerts[idx] = updated
                    break
            else:
                alerts.append(updated)
            return {"result": "success"}
        raise AssertionError(f"Unexpected fake API command: {command}")

    monkeypatch.setattr(audit_alerts.AuditSettingMixin, "SETTINGS", None)
    monkeypatch.setattr(audit_alerts.AuditSettingMixin, "EVENT_TYPES", None)
    monkeypatch.setattr(audit_alerts.AuditSettingMixin, "LAST_USERNAME", "")
    monkeypatch.setattr(audit_alerts.AuditSettingMixin, "LAST_ENTERPRISE_ID", 0)
    monkeypatch.setattr(audit_alerts.api, "communicate", _communicate)
    monkeypatch.setattr(audit_alerts.AuditAlertView, "execute", lambda *_a, **_k: None)
    return audit_alerts


def test_c1b_04_r3_provider_route_refuses_duplicate_owned_recipients_and_rename_before_any_write(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from types import SimpleNamespace

    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    name = "Offline Ambiguous Alert"
    desired_name = "Offline Renamed Alert"
    old_url = "https://old.example.test/offline"
    new_url = "https://new.example.test/offline"
    alerts: list[dict[str, Any]] = [
        {
            "id": 1,
            "name": name,
            "filter": {},
            "recipients": [
                {"id": 1, "name": f"{name}-webhook", "webhook": {"url": old_url}},
                {"id": 2, "name": f"{name}-webhook", "webhook": {"url": old_url}},
                {"id": 3, "name": "unrelated-recipient", "email": "synthetic@example.test"},
            ],
        }
    ]
    params = SimpleNamespace(enterprise={}, license={"enterprise_id": 1}, user="synthetic-user")
    writes: list[dict[str, Any]] = []
    command_calls: list[list[str]] = []
    audit_alerts = _install_pinned_audit_alert_api(
        monkeypatch,
        alerts=alerts,
        expected_params=params,
        writes=writes,
    )

    def _exec_cli(args: list[str]) -> str:
        command_calls.append(list(args))
        cls = {
            "edit": audit_alerts.AuditAlertEdit,
            "recipient": audit_alerts.AuditAlertRecipients,
        }[args[1]]
        cmd = cls()
        cmd.execute(params, **vars(cmd.get_parser().parse_args(args[2:])))
        return ""

    class _MixinProvider(_ComplianceMixin):
        _apply_manifest_path = None

        def _get_keeper_params(self) -> Any:
            return params

        def _run_cmd(self, args: list[str]) -> str:
            return _exec_cli(args)

    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="stream.offline",
        resource_type="evidence_export_schedule",
        title=desired_name,
        keeper_uid="1",
        before={"title": name, "webhook_url": old_url},
        after={"title": desired_name, "webhook_url": new_url},
    )
    plan = build_plan("offline-review", [change], ["stream.offline"])

    with pytest.raises(CapabilityError, match="ambiguous|multiple|duplicate"):
        _MixinProvider().apply_evidence_stream_plan(plan)

    assert writes == []
    assert command_calls == []
    assert alerts[0]["name"] == name
    assert len(alerts[0]["recipients"]) == 3

    cli_provider = CommanderCliProvider(keeper_bin="keeper")
    cli_provider._keeper_params = params
    monkeypatch.setattr(cli_provider, "_run_cmd", _exec_cli)

    with pytest.raises(CapabilityError, match="ambiguous|multiple|duplicate"):
        cli_provider.apply_evidence_stream_plan(plan)

    assert writes == []
    assert command_calls == []
    assert alerts[0]["name"] == name
    assert len(alerts[0]["recipients"]) == 3


def test_c1b_04_r3_provider_route_refuses_duplicate_url_matches_before_any_write(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from types import SimpleNamespace

    alert_name = "UrlAmbiguousAlert"
    old_url = "https://old.example.test/shared-hook"
    new_url = "https://new.example.test/shared-hook"
    alerts: list[dict[str, Any]] = [
        {
            "id": 2,
            "name": alert_name,
            "filter": {},
            "recipients": [
                {"id": 11, "name": "legacy-hook-a", "webhook": {"url": old_url}},
                {"id": 12, "name": "legacy-hook-b", "webhook": {"url": old_url}},
            ],
        }
    ]
    params = SimpleNamespace(enterprise={}, license={"enterprise_id": 1}, user="synthetic-user")
    writes: list[dict[str, Any]] = []
    command_calls: list[list[str]] = []
    audit_alerts = _install_pinned_audit_alert_api(
        monkeypatch,
        alerts=alerts,
        expected_params=params,
        writes=writes,
    )

    class _Provider(_ComplianceMixin):
        _apply_manifest_path = None

        def _get_keeper_params(self) -> Any:
            return params

        def _run_cmd(self, args: list[str]) -> str:
            command_calls.append(list(args))
            cls = {
                "edit": audit_alerts.AuditAlertEdit,
                "recipient": audit_alerts.AuditAlertRecipients,
            }[args[1]]
            cmd = cls()
            cmd.execute(params, **vars(cmd.get_parser().parse_args(args[2:])))
            return ""

    plan = build_plan(
        "url-ambig",
        [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="stream.url_ambig",
                resource_type="evidence_export_schedule",
                title="RenamedUrlAmbig",
                keeper_uid="2",
                before={"title": alert_name, "webhook_url": old_url},
                after={"title": "RenamedUrlAmbig", "webhook_url": new_url},
            )
        ],
        ["stream.url_ambig"],
    )

    with pytest.raises(CapabilityError, match="ambiguous|multiple"):
        _Provider().apply_evidence_stream_plan(plan)

    assert writes == []
    assert command_calls == []
    assert alerts[0]["name"] == alert_name


def test_c1b_04_r3_provider_route_refuses_rename_collision_and_duplicate_alert_names_before_write(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from types import SimpleNamespace

    old_url = "https://old.example.test/a"
    new_url = "https://new.example.test/b"
    alerts: list[dict[str, Any]] = [
        {
            "id": 1,
            "name": "AlertA",
            "filter": {},
            "recipients": [{"id": 1, "name": "AlertA-webhook", "webhook": {"url": old_url}}],
        },
        {
            "id": 2,
            "name": "AlertB",
            "filter": {},
            "recipients": [{"id": 1, "name": "AlertB-webhook", "webhook": {"url": new_url}}],
        },
    ]
    params = SimpleNamespace(enterprise={}, license={"enterprise_id": 1}, user="synthetic-user")
    writes: list[dict[str, Any]] = []
    command_calls: list[list[str]] = []
    audit_alerts = _install_pinned_audit_alert_api(
        monkeypatch,
        alerts=alerts,
        expected_params=params,
        writes=writes,
    )

    class _Provider(_ComplianceMixin):
        _apply_manifest_path = None

        def _get_keeper_params(self) -> Any:
            return params

        def _run_cmd(self, args: list[str]) -> str:
            command_calls.append(list(args))
            cls = {
                "edit": audit_alerts.AuditAlertEdit,
                "recipient": audit_alerts.AuditAlertRecipients,
            }[args[1]]
            cmd = cls()
            cmd.execute(params, **vars(cmd.get_parser().parse_args(args[2:])))
            return ""

    collision_plan = build_plan(
        "rename-collision",
        [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="stream.a",
                resource_type="evidence_export_schedule",
                title="AlertB",
                keeper_uid="1",
                before={"title": "AlertA", "webhook_url": old_url},
                after={"title": "AlertB", "webhook_url": new_url},
            )
        ],
        ["stream.a"],
    )

    with pytest.raises(CapabilityError, match="collision|already exists"):
        _Provider().apply_evidence_stream_plan(collision_plan)

    assert writes == []
    assert command_calls == []
    assert [a["name"] for a in alerts] == ["AlertA", "AlertB"]

    # Duplicate source alert names ("AlertA" x2) or non-numeric alert name must fail closed before any write.
    alerts[1]["name"] = "AlertA"
    audit_alerts.AuditSettingMixin.SETTINGS = None
    dup_source_plan = build_plan(
        "dup-alert-name",
        [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="stream.a",
                resource_type="evidence_export_schedule",
                title="AlertA",
                keeper_uid="AlertA",
                before={"title": "AlertA", "webhook_url": old_url},
                after={"title": "AlertA", "webhook_url": new_url},
            )
        ],
        ["stream.a"],
    )

    with pytest.raises(CapabilityError, match="ambiguous|multiple|numeric alert ID"):
        _Provider().apply_evidence_stream_plan(dup_source_plan)

    assert writes == []
    assert command_calls == []


def test_c1b_04_r3_provider_route_lookup_auth_and_session_failures_fail_closed_and_redact(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from types import SimpleNamespace

    old_url = "https://old.example.test/fail-closed"
    new_url = "https://new.example.test/fail-closed"
    plan = build_plan(
        "fail-closed",
        [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="stream.fc",
                resource_type="evidence_export_schedule",
                title="RenamedFC",
                keeper_uid="1",
                before={"title": "SourceFC", "webhook_url": old_url},
                after={"title": "RenamedFC", "webhook_url": new_url},
            )
        ],
        ["stream.fc"],
    )

    alerts: list[dict[str, Any]] = [
        {
            "id": 1,
            "name": "SourceFC",
            "filter": {},
            "recipients": [{"id": 1, "name": "SourceFC-webhook", "webhook": {"url": old_url}}],
        }
    ]
    writes: list[dict[str, Any]] = []
    command_calls: list[list[str]] = []
    _install_pinned_audit_alert_api(
        monkeypatch,
        alerts=alerts,
        expected_params=None,
        writes=writes,
    )

    # 1) _ComplianceMixin subclass without _get_keeper_params -> CapabilityError, 0 writes, 0 calls
    class _NoParamsProvider(_ComplianceMixin):
        _apply_manifest_path = None

        def _run_cmd(self, args: list[str]) -> str:
            command_calls.append(list(args))
            return ""

    with pytest.raises(CapabilityError):
        _NoParamsProvider().apply_evidence_stream_plan(plan)
    assert writes == []
    assert command_calls == []

    # 2) _get_keeper_params() raises auth/runtime error with secret canary -> redacted + __cause__
    secret_canary = "CanaryAuthPw_998877"  # pragma: allowlist secret
    provider_pw_canary = "lowentropycustompw"  # pragma: allowlist secret

    class _AuthErrorProvider(_ComplianceMixin):
        _apply_manifest_path = None
        _password = provider_pw_canary

        def _get_keeper_params(self) -> Any:
            raise RuntimeError(f"auth failed password={secret_canary} unlock={provider_pw_canary}")

        def _run_cmd(self, args: list[str]) -> str:
            command_calls.append(list(args))
            return ""

    with pytest.raises(CapabilityError) as auth_exc_info:
        _AuthErrorProvider().apply_evidence_stream_plan(plan)
    auth_err = auth_exc_info.value
    assert isinstance(auth_err.__cause__, RuntimeError)
    for rendered in (
        auth_err.reason,
        str(auth_err.context),
        str(auth_err.next_action),
        str(auth_err),
    ):
        assert secret_canary not in rendered
        assert provider_pw_canary not in rendered
    assert writes == []
    assert command_calls == []

    # 3) _get_keeper_params() returns None or non-live SimpleNamespace(enterprise=None, ...)
    for bad_params in (
        None,
        SimpleNamespace(enterprise=None, license={"enterprise_id": 1}, user="u"),
    ):

        class _MissingEnterpriseProvider(_ComplianceMixin):
            _apply_manifest_path = None

            def _get_keeper_params(self, _p: Any = bad_params) -> Any:
                return _p

            def _run_cmd(self, args: list[str]) -> str:
                command_calls.append(list(args))
                return ""

        with pytest.raises(CapabilityError):
            _MissingEnterpriseProvider().apply_evidence_stream_plan(plan)
        assert writes == []
        assert command_calls == []

    def _capture_cmd(args: list[str]) -> str:
        command_calls.append(list(args))
        return ""

    # 4) Direct ComplianceHandler(run_cmd=..., apply_manifest_path=None) with unmocked AuditSettingMixin
    direct_handler = ComplianceHandler(
        run_cmd=_capture_cmd,
        apply_manifest_path=None,
    )
    with pytest.raises(CapabilityError):
        direct_handler.apply_evidence_stream_plan(plan)
    assert writes == []
    assert command_calls == []

    # 5) Target alert not found in AuditAlertFilter -> CapabilityError, 0 writes, 0 calls
    valid_params = SimpleNamespace(enterprise={}, license={"enterprise_id": 1}, user="u")
    empty_alerts: list[dict[str, Any]] = []
    _install_pinned_audit_alert_api(
        monkeypatch,
        alerts=empty_alerts,
        expected_params=valid_params,
        writes=writes,
    )

    class _ValidSessionProvider(_ComplianceMixin):
        _apply_manifest_path = None

        def _get_keeper_params(self) -> Any:
            return valid_params

        def _run_cmd(self, args: list[str]) -> str:
            command_calls.append(list(args))
            return ""

    with pytest.raises(CapabilityError, match="not found|lookup failed"):
        _ValidSessionProvider().apply_evidence_stream_plan(plan)
    assert writes == []
    assert command_calls == []

    # 6) api.communicate raises network/API error during get_enterprise_setting -> CapabilityError + redacted
    net_canary = "BearerTokenCanary_XYZ123"  # pragma: allowlist secret
    _install_pinned_audit_alert_api(
        monkeypatch,
        alerts=alerts,
        expected_params=valid_params,
        writes=writes,
        fail_get_setting=RuntimeError(
            f"network failure Authorization: Bearer {net_canary}"  # pragma: allowlist secret
        ),
    )
    with pytest.raises(CapabilityError) as net_exc_info:
        _ValidSessionProvider().apply_evidence_stream_plan(plan)
    net_err = net_exc_info.value
    assert isinstance(net_err.__cause__, RuntimeError)
    assert net_canary not in str(net_err)
    assert net_canary not in net_err.reason
    assert writes == []
    assert command_calls == []


def test_c1b_04_r3_provider_route_lifecycle_rename_zero_hook_and_cold_live_hydration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keepercommander.params import KeeperParams

    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    old_url = "https://old.example.test/live-stream"
    url_1 = "https://new1.example.test/live-stream"
    url_2 = "https://new2.example.test/live-stream"
    renamed_url = "https://renamed.example.test/live-stream"
    unrelated_hook = "https://splunk.example.test/hec"

    alerts: list[dict[str, Any]] = [
        {
            "id": 1,
            "name": "AlertA",
            "filter": {},
            "recipients": [
                {"id": 1, "name": "AlertA-webhook", "webhook": {"url": old_url}},
                {"id": 2, "name": "secops-email", "email": "secops@example.test"},
                {"id": 3, "name": "splunk-custom", "webhook": {"url": unrelated_hook}},
            ],
        },
        {
            "id": 2,
            "name": "ZeroHookAlert",
            "filter": {},
            "recipients": [{"id": 1, "name": "secops-email", "email": "secops@example.test"}],
        },
    ]

    cold_params: Any = KeeperParams()
    cold_params.session_token = "live-session-tok-r3"  # pragma: allowlist secret
    cold_params.user = "compliance-admin@example.test"
    cold_params.license = {"enterprise_id": 77}
    assert cold_params.enterprise is None

    enterprise_queries: list[Any] = []

    def _fake_query_enterprise(p: Any) -> None:
        enterprise_queries.append(p)
        p.enterprise = {"nodes": [{"node_id": 1, "data": {}}]}

    monkeypatch.setattr("keepercommander.api.query_enterprise", _fake_query_enterprise)

    writes: list[dict[str, Any]] = []
    command_calls: list[list[str]] = []
    audit_alerts = _install_pinned_audit_alert_api(
        monkeypatch,
        alerts=alerts,
        expected_params=cold_params,
        writes=writes,
    )

    provider = CommanderCliProvider(keeper_bin="keeper")
    provider._keeper_params = cold_params

    def _exec_cli(args: list[str]) -> str:
        command_calls.append(list(args))
        cls = {
            "edit": audit_alerts.AuditAlertEdit,
            "recipient": audit_alerts.AuditAlertRecipients,
        }[args[1]]
        cmd = cls()
        cmd.execute(cold_params, **vars(cmd.get_parser().parse_args(args[2:])))
        return ""

    monkeypatch.setattr(provider, "_run_cmd", _exec_cli)

    # 1) Cold live session auto-hydrates enterprise; repeated UPDATE edits in place & preserves unrelated
    for prev_u, next_u in ((old_url, url_1), (url_1, url_2)):
        command_calls.clear()
        upd_plan = build_plan(
            "live-lifecycle",
            [
                Change(
                    kind=ChangeKind.UPDATE,
                    uid_ref="stream.a",
                    resource_type="evidence_export_schedule",
                    title="AlertA",
                    keeper_uid="1",
                    before={"title": "AlertA", "webhook_url": prev_u},
                    after={"title": "AlertA", "webhook_url": next_u},
                )
            ],
            ["stream.a"],
        )
        outcomes = provider.apply_evidence_stream_plan(upd_plan)
        assert outcomes[0].action == "update"
        assert command_calls[-1][3] == "edit"
        assert len(alerts[0]["recipients"]) == 3
        by_name = {r["name"]: r for r in alerts[0]["recipients"]}
        assert by_name["AlertA-webhook"]["webhook"]["url"] == next_u
        assert by_name["secops-email"]["email"] == "secops@example.test"
        assert by_name["splunk-custom"]["webhook"]["url"] == unrelated_hook

    assert len(enterprise_queries) == 1
    assert cold_params.enterprise is not None

    # 2) Alert rename ("AlertA" -> "AlertB") renames alert and owned recipient in place
    command_calls.clear()
    rename_plan = build_plan(
        "live-lifecycle",
        [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="stream.a",
                resource_type="evidence_export_schedule",
                title="AlertB",
                keeper_uid="1",
                before={"title": "AlertA", "webhook_url": url_2},
                after={"title": "AlertB", "webhook_url": renamed_url},
            )
        ],
        ["stream.a"],
    )
    provider.apply_evidence_stream_plan(rename_plan)
    assert alerts[0]["name"] == "AlertB"
    assert command_calls[-1][3] == "edit"
    assert len(alerts[0]["recipients"]) == 3
    by_name_renamed = {r["name"]: r for r in alerts[0]["recipients"]}
    assert "AlertA-webhook" not in by_name_renamed
    assert by_name_renamed["AlertB-webhook"]["webhook"]["url"] == renamed_url

    # 3) 0-existing-webhook alert adds f"{name}-webhook" cleanly on UPDATE through provider route
    command_calls.clear()
    zero_hook_plan = build_plan(
        "live-lifecycle",
        [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="stream.zero",
                resource_type="evidence_export_schedule",
                title="ZeroHookAlert",
                keeper_uid="2",
                before={"title": "ZeroHookAlert"},
                after={"title": "ZeroHookAlert", "webhook_url": url_1},
            )
        ],
        ["stream.zero"],
    )
    provider.apply_evidence_stream_plan(zero_hook_plan)
    assert command_calls[-1][3] == "add"
    assert len(alerts[1]["recipients"]) == 2
    by_name_zero = {r["name"]: r for r in alerts[1]["recipients"]}
    assert by_name_zero["ZeroHookAlert-webhook"]["webhook"]["url"] == url_1
    assert by_name_zero["secops-email"]["email"] == "secops@example.test"
