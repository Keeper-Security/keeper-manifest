from __future__ import annotations

import os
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


# ---------------------------------------------------------------------------
# Slice 3D (KM-21 / KM-22): cmd_bundle._generate_bundle per-bundle memoization
# ---------------------------------------------------------------------------


def test_km22_generate_bundle_memoizes_duplicate_reports_and_deepcopies_nested_evidence(
    tmp_path: Path,
) -> None:
    import json
    import stat

    import keeper_manifest._obs as obs
    from keeper_manifest.cli.cmd_bundle import _generate_bundle

    controls: list[dict[str, object]] = []
    for idx in range(5):
        # Mix alias 'security-audit' and canonical 'security-audit-report' with identical args.
        controls.append(
            {
                "control_id": f"AUD-{idx + 1}",
                "description": f"Audit control {idx + 1}",
                "report": "security-audit" if idx % 2 == 0 else "security-audit-report",
                "report_args": ["--quiet"],
                "evidence_file": f"audit/aud-{idx + 1}.json",
            }
        )
    for idx in range(5):
        controls.append(
            {
                "control_id": f"CMP-{idx + 1}",
                "description": f"Compliance control {idx + 1}",
                "report": "compliance-report",
                "report_args": ["--rebuild"],
                "evidence_file": f"compliance/cmp-{idx + 1}.json",
            }
        )

    manifest_data: dict[str, object] = {
        "schema": "compliance-bundle.v1",
        "name": "soc2-dedup-bundle",
        "frameworks": ["soc2-type2"],
        "controls": controls,
    }

    calls: list[tuple[str, tuple[str, ...]]] = []

    def fake_runner(report_type: str, extra_args: list[str]) -> dict[str, object]:
        calls.append((report_type, tuple(extra_args)))
        return {
            "command": report_type,
            "rows": [{"finding": f"row-for-{report_type}", "tags": ["clean"]}],
            "meta": {"nested": {"args": list(extra_args)}},
        }

    def mutating_progress(
        control_id: str, _evidence_file: str, evidence: dict[str, object]
    ) -> None:
        if control_id in {"AUD-1", "CMP-1"}:
            rows = evidence["rows"]
            assert isinstance(rows, list)
            rows[0]["mutated_by"] = control_id  # type: ignore[index]
            rows[0]["tags"].append(control_id)  # type: ignore[index]
            meta = evidence["meta"]
            assert isinstance(meta, dict)
            meta["nested"]["polluted"] = control_id  # type: ignore[index]

    out_dir = tmp_path / "bundle-out"
    telemetry_scope = getattr(obs, "telemetry_scope", None)
    if callable(telemetry_scope):
        with telemetry_scope() as tel:
            errors, index_path = _generate_bundle(
                manifest_data,
                str(out_dir),
                report_runner=fake_runner,
                progress=mutating_progress,
            )
            snap = tel.snapshot()
    else:
        errors, index_path = _generate_bundle(
            manifest_data,
            str(out_dir),
            report_runner=fake_runner,
            progress=mutating_progress,
        )
        snap = None

    assert errors == 0
    # 10 controls sharing 2 canonical (report, args) pairs must invoke runner only 2 times!
    assert len(calls) == 2

    index_doc = json.loads(index_path.read_text(encoding="utf-8"))
    assert len(index_doc["controls"]) == 10
    assert all(entry["status"] == "ok" for entry in index_doc["controls"])

    for ctrl in controls:
        cid = str(ctrl["control_id"])
        ev_path = out_dir / str(ctrl["evidence_file"])
        assert ev_path.is_file()
        if os.name != "nt":
            assert stat.S_IMODE(ev_path.stat().st_mode) == 0o600
        ev_doc = json.loads(ev_path.read_text(encoding="utf-8"))
        assert ev_doc["_control_id"] == cid
        assert ev_doc["_description"] == str(ctrl["description"])
        if cid not in {"AUD-1", "CMP-1"}:
            assert "mutated_by" not in ev_doc["rows"][0]
            assert ev_doc["rows"][0]["tags"] == ["clean"]
            assert "polluted" not in ev_doc["meta"]["nested"]

    assert snap is not None
    assert snap["counters"]["cache_misses"] == 2
    assert snap["counters"]["cache_hits"] == 8


def test_km22_generate_bundle_isolates_distinct_args_provider_folder_and_context(
    tmp_path: Path,
) -> None:
    import click

    from keeper_manifest.cli.cmd_bundle import _generate_bundle

    manifest_data: dict[str, object] = {
        "schema": "compliance-bundle.v1",
        "name": "isolation-bundle",
        "frameworks": ["iso27001"],
        "controls": [
            {
                "control_id": "C-1",
                "description": "Default args",
                "report": "risk-report",
                "report_args": [],
                "evidence_file": "c1.json",
            },
            {
                "control_id": "C-2",
                "description": "Quiet args",
                "report": "risk-report",
                "report_args": ["--quiet"],
                "evidence_file": "c2.json",
            },
            {
                "control_id": "C-3",
                "description": "Sanitize args",
                "report": "risk-report",
                "report_args": ["--sanitize-uids"],
                "evidence_file": "c3.json",
            },
        ],
    }

    seen_calls: list[tuple[str, tuple[str, ...], str, str, str]] = []

    def context_aware_runner(report_type: str, extra_args: list[str]) -> dict[str, object]:
        ctx = click.get_current_context(silent=True)
        obj = ctx.obj if ctx is not None and isinstance(ctx.obj, dict) else {}
        seen_calls.append(
            (
                report_type,
                tuple(extra_args),
                str(obj.get("provider", "")),
                str(obj.get("folder_uid", "")),
                str(obj.get("ksm_creds_record_uid", "")),
            )
        )
        return {"rows": [{"provider": obj.get("provider"), "folder": obj.get("folder_uid")}]}

    # Distinct extra_args within one bundle must never collide.
    ctx_a = click.Context(
        click.Command("bundle"),
        obj={
            "provider": "commander",
            "folder_uid": "FOLDER-A",
            "ksm_creds_record_uid": "KSM-1",
        },
    )
    with ctx_a:
        errors_a, _ = _generate_bundle(
            manifest_data,
            str(tmp_path / "out-a"),
            report_runner=context_aware_runner,
        )
    assert errors_a == 0
    assert len(seen_calls) == 3

    # Mutating Click context (provider / folder_uid / ksm_creds_record_uid) mid-bundle must isolate keys.
    dynamic_manifest: dict[str, object] = {
        "schema": "compliance-bundle.v1",
        "name": "ctx-switch-bundle",
        "frameworks": ["soc2-type2"],
        "controls": [
            {
                "control_id": "CTX-1",
                "report": "password-report",
                "report_args": ["--quiet"],
                "evidence_file": "ctx1.json",
            },
            {
                "control_id": "CTX-2",
                "report": "password-report",
                "report_args": ["--quiet"],
                "evidence_file": "ctx2.json",
            },
            {
                "control_id": "CTX-3",
                "report": "password-report",
                "report_args": ["--quiet"],
                "evidence_file": "ctx3.json",
            },
        ],
    }
    ctx_calls = [0]

    def switching_runner(_report_type: str, _extra_args: list[str]) -> dict[str, object]:
        ctx_calls[0] += 1
        ctx = click.get_current_context(silent=True)
        assert ctx is not None and isinstance(ctx.obj, dict)
        current_folder = ctx.obj["folder_uid"]
        # After control 1 runs, simulate context folder switch before control 2, then keep same for control 3.
        if ctx_calls[0] == 1:
            ctx.obj["folder_uid"] = "FOLDER-B"
        return {"rows": [{"folder_seen": current_folder}]}

    ctx_switch = click.Context(
        click.Command("bundle"),
        obj={"provider": "commander", "folder_uid": "FOLDER-A", "ksm_creds_record_uid": "KSM-1"},
    )
    with ctx_switch:
        errors_sw, _ = _generate_bundle(
            dynamic_manifest,
            str(tmp_path / "out-switch"),
            report_runner=switching_runner,
        )
    assert errors_sw == 0
    # CTX-1 ran on FOLDER-A (miss), CTX-2 saw FOLDER-B (miss -> must re-run!), CTX-3 saw FOLDER-B (hit).
    assert ctx_calls[0] == 2


def test_km22_generate_bundle_never_caches_failed_reports_and_retains_zero_global_cache(
    tmp_path: Path,
) -> None:
    import json

    from keeper_manifest.cli.cmd_bundle import _generate_bundle

    manifest_data: dict[str, object] = {
        "schema": "compliance-bundle.v1",
        "name": "transient-failure-bundle",
        "frameworks": ["fedramp-high"],
        "controls": [
            {
                "control_id": "F-1",
                "report": "password-report",
                "report_args": ["--quiet"],
                "evidence_file": "f1.json",
            },
            {
                "control_id": "F-2",
                "report": "password-report",
                "report_args": ["--quiet"],
                "evidence_file": "f2.json",
            },
            {
                "control_id": "F-3",
                "report": "password-report",
                "report_args": ["--quiet"],
                "evidence_file": "f3.json",
            },
        ],
    }

    attempts = [0]

    def flaky_runner(_report_type: str, _extra_args: list[str]) -> dict[str, object]:
        attempts[0] += 1
        if attempts[0] == 1:
            return {"error": "report exit 6", "stderr": "temporary session glitch"}
        return {"rows": [{"attempt": attempts[0]}]}

    out_1 = tmp_path / "run-1"
    errors_1, index_1 = _generate_bundle(
        manifest_data,
        str(out_1),
        report_runner=flaky_runner,
    )

    # F-1 failed (not cached), F-2 retried and succeeded (cached), F-3 reused F-2's cached success.
    assert errors_1 == 1
    assert attempts[0] == 2
    statuses_1 = [c["status"] for c in json.loads(index_1.read_text(encoding="utf-8"))["controls"]]
    assert statuses_1 == ["error", "ok", "ok"]

    # Separate _generate_bundle invocation must start with an empty cache (zero global reuse).
    out_2 = tmp_path / "run-2"
    errors_2, _ = _generate_bundle(
        manifest_data,
        str(out_2),
        report_runner=flaky_runner,
    )
    assert errors_2 == 0
    assert attempts[0] == 3
