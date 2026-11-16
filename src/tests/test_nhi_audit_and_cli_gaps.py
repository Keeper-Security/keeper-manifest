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
    assert summary["active_nhis"] == 5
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


def test_cli_import_from_cyberark(tmp_path: Path) -> None:
    """Verify top-level `keeper-manifest import --from-cyberark` delegates to CyberArk converter/Commander."""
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
    assert doc["schema"] == "pam-environment.v1"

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
