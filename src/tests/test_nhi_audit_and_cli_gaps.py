"""Tests for NHI auditing, tier compliance, license optimization, and CLI/MCP gaps."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from keeper_manifest.cli._report.nhi_audit import (
    render_nhi_audit_table,
    run_nhi_audit_report,
)
from keeper_manifest.cli.main import cli
from keeper_manifest.core.manifest import read_manifest_document
from keeper_manifest.core.schema import validate_manifest


@pytest.mark.parametrize("envelope", [None, [], "bad", 3, True])
@pytest.mark.parametrize("mixed", [False, True])
def test_r4_retained_nhi_malformed_envelope_degrades_and_keeps_agents(
    envelope: object, mixed: bool
) -> None:
    from types import SimpleNamespace

    state: dict[str, object] = {"nhi_report": envelope}
    if mixed:
        state["agents"] = [{"uid": "valid-agent", "name": "Agent"}]
    payload = run_nhi_audit_report(
        provider=SimpleNamespace(
            discover_nhi=lambda *_a: state,
            discover_ksm_apps=lambda: [],
        )
    )
    observation = payload["meta"]["observation"]
    assert observation["status"] == "partial"
    assert not observation["verified_empty"]
    assert "mock:nhi-report" in observation["degraded_sources"]
    assert payload["summary"]["total_nhis"] == int(mixed)
    assert payload["tier_compliance"]["evidence_complete"] is False
    assert payload["tier_compliance"]["compliance_score_pct"] is None


@pytest.mark.parametrize("source_key", ["pam_users", "pam_resources", "gateways", "agents"])
@pytest.mark.parametrize(
    "bad_row",
    [
        {},
        {"uid": " \t"},
        {"uid": 123},
        {"uid": True},
        {"uid": []},
        {"uid": {"bad": 1}},
        {"uid_ref": " "},
        " \t",
        None,
    ],
)
@pytest.mark.parametrize("mixed", [False, True])
def test_r4_retained_nhi_malformed_rows_withhold_complete_compliance(
    source_key: str, bad_row: object, mixed: bool
) -> None:
    from types import SimpleNamespace

    rows = [bad_row]
    if mixed:
        rows.append({"uid": "valid-identity", "name": "Valid identity"})
    payload = run_nhi_audit_report(
        provider=SimpleNamespace(
            discover_nhi=lambda *_a: {source_key: rows},
            discover_ksm_apps=lambda: [],
        )
    )
    observation = payload["meta"]["observation"]
    expected_source = "mock:vault-nhi" if source_key == "agents" else "mock:nhi-report"
    assert expected_source in observation["degraded_sources"]
    assert observation["status"] == "partial" and not observation["verified_empty"]
    assert payload["summary"]["total_nhis"] == int(mixed)
    assert payload["tier_compliance"]["evidence_complete"] is False
    assert payload["tier_compliance"]["compliance_score_pct"] is None
    if mixed:
        assert payload["nhis"][0]["source"] == expected_source


@pytest.mark.parametrize("source_key", ["pam_users", "pam_resources", "gateways", "agents"])
@pytest.mark.parametrize("rows", [[], [{"uid": "valid-identity"}], [{"uid_ref": "valid-ref"}]])
def test_r4_retained_nhi_valid_identity_and_legacy_empty_controls(
    source_key: str, rows: list[object]
) -> None:
    from types import SimpleNamespace

    payload = run_nhi_audit_report(
        provider=SimpleNamespace(
            discover_nhi=lambda *_a: {source_key: rows},
            discover_ksm_apps=lambda: [],
        )
    )
    assert payload["meta"]["observation"]["status"] == "complete"
    assert payload["meta"]["observation"]["verified_empty"] is (not rows)
    assert payload["summary"]["total_nhis"] == len(rows)


@pytest.mark.parametrize("source_key", ["pam_users", "pam_resources", "gateways"])
@pytest.mark.parametrize("route", ["provider", "cli"])
def test_r4_retained_nhi_name_only_pam_rows_are_incomplete(
    monkeypatch: pytest.MonkeyPatch, source_key: str, route: str
) -> None:
    from types import SimpleNamespace

    state = {source_key: [{"name": "missing-pam-uid"}]}

    def batch(argv: list[str], **_kwargs: object) -> str:
        return json.dumps(state) if argv[0] == "nhi-report" else "[]"

    monkeypatch.setattr("keeper_manifest.cli._report.runner.run_keeper_batch", batch)
    provider = SimpleNamespace(discover_nhi=lambda *_a: state, discover_ksm_apps=lambda: [])
    payload = run_nhi_audit_report(provider=provider if route == "provider" else None)
    assert payload["meta"]["observation"]["status"] == "partial"
    assert not payload["meta"]["observation"]["verified_empty"]
    assert payload["summary"]["total_nhis"] == 0
    assert payload["tier_compliance"]["compliance_score_pct"] is None


def test_r4_retained_nhi_nested_empty_and_legacy_agent_name_controls() -> None:
    from types import SimpleNamespace

    for state, count in (
        ({"nhi_report": {"pam_users": []}}, 0),
        ({"agents": [{"name": "legacy-agent"}]}, 1),
    ):
        payload = run_nhi_audit_report(
            provider=SimpleNamespace(
                discover_nhi=lambda *_a, value=state: value,
                discover_ksm_apps=lambda: [],
            )
        )
        assert payload["meta"]["observation"]["status"] == "complete"
        assert payload["summary"]["total_nhis"] == count


@pytest.mark.parametrize("source_key", ["pam_users", "pam_resources", "gateways", "agents"])
@pytest.mark.parametrize("inventory", [None, []])
def test_r3_retained_nhi_null_inventory_and_true_empty(source_key: str, inventory: object) -> None:
    from types import SimpleNamespace

    payload = run_nhi_audit_report(
        provider=SimpleNamespace(
            discover_nhi=lambda *_a: {source_key: inventory}, discover_ksm_apps=lambda: []
        )
    )
    observation = payload["meta"]["observation"]
    assert payload["summary"]["total_nhis"] == 0
    assert observation["status"] == ("partial" if inventory is None else "complete")
    assert observation["verified_empty"] is (inventory is not None)


def test_r3_retained_nhi_null_keeps_other_rows_and_legacy_omission() -> None:
    from types import SimpleNamespace

    partial = run_nhi_audit_report(
        provider=SimpleNamespace(
            discover_nhi=lambda *_a: {
                "pam_users": None,
                "pam_resources": [{"uid": "r3-resource", "name": "Resource"}],
            },
            discover_ksm_apps=lambda: [],
        )
    )
    assert partial["summary"]["total_nhis"] == 1
    assert partial["meta"]["observation"]["status"] == "partial"
    for report in (
        run_nhi_audit_report(
            provider=SimpleNamespace(
                discover_nhi=lambda *_a: {"pam_users": []}, discover_ksm_apps=lambda: []
            )
        ),
        run_nhi_audit_report(manifest_documents=[]),
    ):
        assert report["meta"]["observation"]["status"] == "complete"
        assert report["meta"]["observation"]["verified_empty"] is True


def test_nhi_audit_inventory_compliance_and_tier_optimization(tmp_path: Path) -> None:
    """Verify exact NHI counts, rule violations (NHI-001..006), and tier right-sizing."""
    nhi_yaml = tmp_path / "nhi.yaml"
    nhi_yaml.write_text(
        """
schema: nhi-agent.v1
name: test-nhi
agents:
  - uid_ref: nhi.compliant-ro
    name: Compliant ReadOnly Agent
    agent_type: coding_agent
    owner: sec@example.com
    access_tier: read_only
    rotation_schedule_days: 30
    status: active
  - uid_ref: nhi.risky-unowned
    name: High Risk Unapproved Agent
    agent_type: autonomous_agent
    access_tier: high_risk
    requires_human_approval: false
    rotation_schedule_days: 180
    status: active
  - uid_ref: nhi.expired-bot
    name: Expired Bot
    agent_type: ci_runner
    owner: ops@example.com
    access_tier: read_only
    expires_at: "2020-01-01"
    status: expired
""",
        encoding="utf-8",
    )

    ksm_yaml = tmp_path / "ksm.yaml"
    ksm_yaml.write_text(
        """
schema: ksm.v1
name: test-ksm
manager: platform-sec@example.com
apps:
  - uid_ref: ksm.app-a
    name: App A
  - uid_ref: ksm.app-b-dup
    name: App B Duplicate
  - uid_ref: ksm.app-orphan
    name: App Orphan
record_shares:
  - uid_ref: share.a
    app_uid_ref: ksm.app-a
    record_uid_ref: rec.shared-db
    editable: true
  - uid_ref: share.b
    app_uid_ref: ksm.app-b-dup
    record_uid_ref: rec.shared-db
    editable: false
""",
        encoding="utf-8",
    )

    mcp_yaml = tmp_path / "mcp.yaml"
    mcp_yaml.write_text(
        """
schema: mcp-server-allowlist.v1
name: test-mcp
servers:
  - uid_ref: mcp.unpinned
    name: Unpinned Server
    server_uri: "npx @example/mcp"
    transport: stdio
    approved_by: sec@example.com
    access_tier: modifies
""",
        encoding="utf-8",
    )

    report = run_nhi_audit_report(
        manifest_paths=[nhi_yaml, ksm_yaml, mcp_yaml],
        tier_limit=25,
    )

    summary = report["summary"]
    assert summary["includes_ksm_devices"] is True
    assert summary["total_nhis"] == 7
    assert summary["active_nhis"] == 4
    assert summary["unknown_activity_nhis"] == 1
    assert summary["dormant_or_orphan_nhis"] == 2
    assert summary["by_category"]["ai_and_mcp_agents"] == 4
    assert summary["by_category"]["ksm_applications"] == 3
    assert summary["by_tier"]["read_only"] == 4
    assert summary["by_tier"]["modifies"] == 2
    assert summary["by_tier"]["high_risk"] == 1

    compliance = report["tier_compliance"]
    rules = compliance["violations_by_rule"]
    assert rules.get("NHI-001", 0) >= 1  # missing owner on nhi.risky-unowned
    assert rules.get("NHI-002", 0) >= 1  # high_risk without approval
    assert rules.get("NHI-003", 0) >= 1  # rotation 180 > 90
    assert rules.get("NHI-004", 0) >= 1  # editable KSM share
    assert rules.get("NHI-005", 0) >= 1  # unpinned MCP server
    assert rules.get("NHI-006", 0) >= 2  # expired bot + orphan KSM app

    opt = report["tier_optimization"]
    assert opt["provisioned_nhis"] == 7
    assert opt["reclaimable_nhis_count"] == 3  # 2 dormant + 1 duplicate KSM app
    assert opt["optimized_nhi_count"] == 4
    actions = {r["action"] for r in opt["recommendations"]}
    assert "reclaim_dormant_or_expired_nhis" in actions
    assert "consolidate_duplicate_ksm_apps" in actions
    assert "downgrade_to_read_only_tier" in actions

    table_text = render_nhi_audit_table(report)
    assert "NHI Inventory & Tier Breakdown" in table_text
    assert "Tier Compliance & License Optimization" in table_text


def test_cli_report_nhi_audit_and_audit_nhi(tmp_path: Path) -> None:
    """Verify both `keeper-manifest report nhi-audit` and `keeper-manifest audit nhi` CLI commands."""
    nhi_yaml = tmp_path / "nhi.yaml"
    nhi_yaml.write_text(
        """
schema: nhi-agent.v1
name: cli-nhi
agents:
  - uid_ref: nhi.bot-1
    name: Bot 1
    agent_type: ci_runner
    owner: sec@example.com
    access_tier: read_only
    rotation_schedule_days: 30
    status: active
""",
        encoding="utf-8",
    )
    runner = CliRunner()

    res_json = runner.invoke(
        cli,
        [
            "report",
            "nhi-audit",
            "--manifest",
            str(nhi_yaml),
            "--tier-limit",
            "25",
            "--format",
            "json",
        ],
    )
    assert res_json.exit_code == 0, res_json.output
    data = json.loads(res_json.output)
    assert data["command"] == "nhi-audit"
    assert data["summary"]["total_nhis"] == 1
    assert data["tier_optimization"]["tier_compliant"] is True

    res_table = runner.invoke(
        cli,
        ["audit", "nhi", "--manifest", str(nhi_yaml), "--format", "table"],
    )
    assert res_table.exit_code == 0, res_table.output
    assert "Total Provisioned NHIs" in res_table.output


def test_cli_doctor_reports_18_1_9_capabilities() -> None:
    """Verify `keeper-manifest doctor` surfaces Commander 18.1.9 capability checks without loading keepercommander."""
    runner = CliRunner()
    res = runner.invoke(cli, ["doctor"])
    assert res.exit_code == 0, res.output
    assert "pam cnapp (KC-1290)" in res.output
    assert "notification-center" in res.output
    assert "cyberark-import" in res.output
    assert "nhi-report (KPAM-1776)" in res.output


def test_cli_import_from_cyberark(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify top-level `keeper-manifest import --from-cyberark` delegates to CyberArk converter/Commander."""
    monkeypatch.setattr(
        "socket.getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 443))]
    )
    export_json = tmp_path / "cyberark.json"
    export_json.write_text(
        json.dumps(
            [
                {
                    "id": "acc_1",
                    "name": "prod-db",
                    "address": "db.internal",
                    "userName": "dbadmin",
                    "platformId": "PostgreSQL",
                    "safeName": "ProdSafe",
                }
            ]
        ),
        encoding="utf-8",
    )
    out_yaml = tmp_path / "pam.yaml"
    runner = CliRunner()
    res = runner.invoke(
        cli,
        ["import", "--from-cyberark", "--cyberark-json", str(export_json), "-o", str(out_yaml)],
    )
    assert res.exit_code == 0, res.output
    assert out_yaml.is_file()
    doc = read_manifest_document(out_yaml)
    assert doc["schema"] == "keeper-vault.v1"
    assert len(doc["records"]) == 1

    res_host = runner.invoke(
        cli,
        ["import", "--from-cyberark", "--pvwa-host", "pvwa.acme.internal", "--dry-run"],
    )
    assert res_host.exit_code == 0, res_host.output
    payload = json.loads(res_host.output)
    assert payload["delegated_command"] == "pam project cyberark-import"
    assert payload["kwargs"]["server"] == "pvwa.acme.internal"


def test_mcp_nhi_audit_tool(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify MCP `nhi_audit` tool returns NHI inventory and receipt."""
    import sys

    from keeper_manifest_mcp_server.tools.plan_propose import nhi_audit

    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))

    for mod_name in [
        name
        for name in list(sys.modules)
        if name == "keepercommander" or name.startswith("keepercommander.")
    ]:
        monkeypatch.delitem(sys.modules, mod_name, raising=False)

    nhi_yaml = tmp_path / "nhi.yaml"
    nhi_yaml.write_text(
        """
schema: nhi-agent.v1
name: mcp-nhi
agents:
  - uid_ref: nhi.mcp-bot
    name: MCP Bot
    agent_type: mcp_client
    owner: sec@example.com
    access_tier: read_only
    rotation_schedule_days: 30
    status: active
""",
        encoding="utf-8",
    )
    res = nhi_audit(str(nhi_yaml), tier_limit=25)
    assert res["applied"] is False
    assert res["plan_object"]["summary"]["total_nhis"] == 1
    assert res["receipt"]["tool"] == "keeper-manifest.nhi_audit"


def test_updated_showcase_manifests_validate() -> None:
    """Verify all 5 updated secondary showcase manifests validate cleanly."""
    repo_root = Path(__file__).resolve().parents[2]
    paths = [
        repo_root / "examples/showcase/per-mc/legal/cspm-remediation.yaml",
        repo_root / "examples/showcase/per-mc/legal/secret-scanner.yaml",
        repo_root / "examples/showcase/roadmap-gap/nhi-agent.yaml",
        repo_root / "examples/showcase/roadmap-gap/mcp-server-allowlist.yaml",
        repo_root / "examples/showcase/roadmap-gap/agentic-skill-policy.yaml",
    ]
    for p in paths:
        doc = read_manifest_document(p)
        fam = validate_manifest(doc)
        assert fam == doc["schema"]


def test_import_from_cloud_secrets_dry_run() -> None:
    """Verify `keeper-manifest import` supports `--from-aws`, `--from-azure`, `--from-gcp`."""
    runner = CliRunner()
    for flag, expected_cmd, extra in [
        (
            "--from-aws",
            "aws-secrets-import",
            ["--cloud-region", "us-east-1", "--filter-prefix", "prod/"],
        ),
        ("--from-azure", "azure-secrets-import", ["--azure-vault", "kv-acme-prod"]),
        ("--from-gcp", "gcp-secrets-import", ["--gcp-project", "acme-sec-prod"]),
    ]:
        res = runner.invoke(cli, ["import", flag, *extra, "--dry-run"])
        assert res.exit_code == 0, res.output
        payload = json.loads(res.output)
        assert payload["kwargs"]["dry_run"] is True
        assert payload["delegated_command"] == expected_cmd


def test_km13_nhi_audit_partial_source_failure_vs_all_sources_verified_empty(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """KM-13: NHI audit keeps partial rows when one source fails, prevents verified_empty when any source fails, and marks verified_empty when all queried sources succeed empty."""
    from keeper_manifest.core.errors import CapabilityError

    # 1. Partial rows: nhi-report returns 1 PAM user, KSM usage fails -> keeps 1 row, status="partial", verified_empty=False!
    def batch_pam_ok_ksm_fail(argv: list[str], **_kw: object) -> str:
        if argv[0] == "nhi-report":
            return json.dumps({"pam_users": [{"uid": "PamUserPartial00000001", "title": "DB Bot"}]})
        raise CapabilityError(reason="KSM unavailable", next_action="enable KSM")

    monkeypatch.setattr(
        "keeper_manifest.cli._report.runner.run_keeper_batch", batch_pam_ok_ksm_fail
    )
    partial_report = run_nhi_audit_report(provider=None)
    assert partial_report["summary"]["total_nhis"] == 1
    obs_partial = partial_report["meta"].get("observation")
    assert isinstance(obs_partial, dict), "meta.observation missing from nhi-audit report"
    assert obs_partial["status"] == "partial"
    assert obs_partial["verified_empty"] is False
    assert "ksm-usage" in obs_partial["degraded_sources"]

    # 2. Zero rows because 1 source succeeded empty and 1 source was unavailable -> MUST NOT claim verified_empty!
    def batch_pam_empty_ksm_fail(argv: list[str], **_kw: object) -> str:
        if argv[0] == "nhi-report":
            return json.dumps({"pam_users": [], "pam_resources": [], "gateways": []})
        raise CapabilityError(reason="KSM unavailable", next_action="enable KSM")

    monkeypatch.setattr(
        "keeper_manifest.cli._report.runner.run_keeper_batch", batch_pam_empty_ksm_fail
    )
    unverified_zero = run_nhi_audit_report(provider=None)
    assert unverified_zero["summary"]["total_nhis"] == 0
    obs_unverified = unverified_zero["meta"].get("observation")
    assert isinstance(obs_unverified, dict)
    assert obs_unverified["status"] == "partial"
    assert obs_unverified["verified_empty"] is False
    assert "ksm-usage" in obs_unverified["degraded_sources"]

    # 3. Both sources fail completely -> status="failed", verified_empty=False!
    monkeypatch.setattr(
        "keeper_manifest.cli._report.runner.run_keeper_batch",
        lambda _argv, **_kw: (_ for _ in ()).throw(
            CapabilityError(reason="session expired", next_action="login")
        ),
    )
    failed_report = run_nhi_audit_report(provider=None)
    obs_failed = failed_report["meta"].get("observation")
    assert isinstance(obs_failed, dict)
    assert obs_failed["status"] == "failed"
    assert obs_failed["verified_empty"] is False

    # 4. All queried sources succeed with 0 items -> status="complete", verified_empty=True!
    def batch_all_empty(argv: list[str], **_kw: object) -> str:
        if argv[0] == "nhi-report":
            return json.dumps({"pam_users": [], "pam_resources": [], "gateways": []})
        return "[]"

    monkeypatch.setattr("keeper_manifest.cli._report.runner.run_keeper_batch", batch_all_empty)
    verified_zero = run_nhi_audit_report(provider=None)
    assert verified_zero["summary"]["total_nhis"] == 0
    obs_verified = verified_zero["meta"].get("observation")
    assert isinstance(obs_verified, dict)
    assert obs_verified["status"] == "complete"
    assert obs_verified["verified_empty"] is True
    assert obs_verified["degraded_sources"] == []


def test_km13_r2_nhi_audit_error_envelope_malformed_rows_and_skipped_ksm_source() -> None:
    """C2A-OBS-04 & C2A-OBS-05: NHI audit rejects error envelopes and string/scalar rows, and marks skipped KSM source as partial + includes_ksm_devices=False."""
    import types

    # 1. Error envelope from discover_nhi + discover_ksm_state -> failed, verified_empty=False, 0 rows.
    denied_rep = run_nhi_audit_report(
        provider=types.SimpleNamespace(
            discover_nhi=lambda *_a: {"error": "denied"},
            discover_ksm_state=lambda *_a: {"error": "denied"},
        )
    )
    assert denied_rep["summary"]["total_nhis"] == 0
    assert denied_rep["meta"]["observation"]["status"] == "failed"
    assert denied_rep["meta"]["observation"]["verified_empty"] is False

    # 2. Malformed string sequence {"pam_users": "invalid"} MUST NOT iterate characters into 6 bogus identities!
    malformed_rep = run_nhi_audit_report(
        provider=types.SimpleNamespace(
            discover_nhi=lambda *_a: {"pam_users": "invalid"},
            discover_ksm_apps=lambda *_a: [],
        )
    )
    assert malformed_rep["summary"]["total_nhis"] == 0
    assert malformed_rep["meta"]["observation"]["status"] == "partial"
    assert malformed_rep["meta"]["observation"]["verified_empty"] is False

    # 3. Skipped KSM source (provider lacks discover_ksm_state/discover_ksm_apps) -> partial, verified_empty=False, includes_ksm_devices=False!
    skipped_ksm = run_nhi_audit_report(
        provider=types.SimpleNamespace(discover_nhi=lambda *_a: {"pam_users": []})
    )
    assert skipped_ksm["summary"]["total_nhis"] == 0
    assert skipped_ksm["summary"]["includes_ksm_devices"] is False
    assert skipped_ksm["meta"]["observation"]["status"] == "partial"
    assert skipped_ksm["meta"]["observation"]["verified_empty"] is False
    assert "ksm-usage" in skipped_ksm["meta"]["observation"]["degraded_sources"]

    # 4. Controls: true empty (both sources supported & empty) and offline empty (manifest_documents=[]) remain complete + verified_empty=True!
    true_empty = run_nhi_audit_report(
        provider=types.SimpleNamespace(
            discover_nhi=lambda *_a: {"pam_users": []},
            discover_ksm_apps=lambda *_a: [],
        )
    )
    assert true_empty["summary"]["includes_ksm_devices"] is True
    assert true_empty["meta"]["observation"]["status"] == "complete"
    assert true_empty["meta"]["observation"]["verified_empty"] is True

    offline_empty = run_nhi_audit_report(manifest_documents=[])
    assert offline_empty["meta"]["observation"]["status"] == "complete"
    assert offline_empty["meta"]["observation"]["verified_empty"] is True
