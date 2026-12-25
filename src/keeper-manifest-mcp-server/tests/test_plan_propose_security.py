"""Regression coverage for offline proposal trust boundaries."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from keeper_manifest_mcp_server.tools.plan_propose import nhi_audit, propose_keeper_ss_migration


@pytest.mark.parametrize("live_opt_in", ["0", "1"])
def test_nhi_audit_requires_manifest_without_touching_commander(monkeypatch, live_opt_in: str) -> None:
    from keeper_manifest.cli._report import nhi_audit as report

    calls = []
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_ALLOW_LIVE_PROVIDERS", live_opt_in)
    monkeypatch.setattr(report.keeper_runner, "run_keeper_batch", lambda *a, **k: calls.append(a) or "{}")
    result = nhi_audit()
    assert result.get("status") == "error"
    assert "manifest" in result.get("error", "").lower()
    assert calls == []


def _manifest(path: Path) -> Path:
    path.write_text(
        json.dumps(
            {
                "schema": "nhi-agent.v1",
                "resources": [
                    {"uid_ref": "audit.canary", "name": "audit-canary", "owner_email": "owner@example.test"},
                ],
            }
        )
    )
    return path


def _findings(path: Path, source: str = "missing.env") -> Path:
    path.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "file": source,
                        "line": 1,
                        "key": "DB_PASSWORD",
                        "liveness_verified": True,
                    }
                ]
            }
        )
    )
    return path


def test_nhi_audit_reads_only_workspace_manifest(monkeypatch, tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(workspace))
    outside = _manifest(tmp_path / "outside.json")
    result = nhi_audit(str(outside))
    assert "error" in result
    assert "audit-canary" not in json.dumps(result)
    inside = _manifest(workspace / "inside.json")
    assert "audit-canary" in json.dumps(nhi_audit(str(inside)))


@pytest.mark.parametrize("tier_limit", [True, "10", 1.5])
def test_nhi_audit_rejects_noninteger_limit(monkeypatch, tmp_path: Path, tier_limit) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))
    result = nhi_audit(str(_manifest(tmp_path / "inside.json")), tier_limit=tier_limit)
    assert "error" in result


def test_scanner_proposal_rejects_findings_outside_workspace(monkeypatch, tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(workspace))
    result = propose_keeper_ss_migration(str(_findings(tmp_path / "outside.json")))
    assert "error" in result


@pytest.mark.parametrize("source_kind", ["absolute", "parent", "symlink"])
def test_scanner_proposal_rejects_source_escape(monkeypatch, tmp_path: Path, source_kind: str) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    outside = tmp_path / "outside.env"
    outside.write_text("DB_PASSWORD=synthetic-scanner-canary\n")
    if source_kind == "absolute":
        source = str(outside)
    elif source_kind == "parent":
        source = "../outside.env"
    else:
        (workspace / "link.env").symlink_to(outside)
        source = "link.env"
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(workspace))
    result = propose_keeper_ss_migration(str(_findings(workspace / "findings.json", source)))
    assert "error" in result


def test_scanner_proposal_bounds_referenced_source(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_MAX_MANIFEST_BYTES", "256")
    (tmp_path / "large.env").write_text("DB_PASSWORD=" + "x" * 512)
    result = propose_keeper_ss_migration(str(_findings(tmp_path / "findings.json", "large.env")))
    assert "error" in result


def test_scanner_proposal_validates_boolean_flag(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))
    result = propose_keeper_ss_migration(
        str(_findings(tmp_path / "findings.json")),
        require_liveness_verified="false",
    )
    assert "error" in result


@pytest.mark.parametrize("tool", [nhi_audit, propose_keeper_ss_migration])
def test_proposals_bound_actual_read_after_small_stat(monkeypatch, tmp_path: Path, tool) -> None:
    from types import SimpleNamespace

    path = tmp_path / "growing.json"
    path.write_text(json.dumps({"findings": [], "padding": "x" * 1024}))
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_MAX_MANIFEST_BYTES", "128")
    original_stat = Path.stat

    def stat_with_old_size(self, *args, **kwargs):
        result = original_stat(self, *args, **kwargs)
        if self == path:
            return SimpleNamespace(st_size=1, st_mode=result.st_mode)
        return result

    monkeypatch.setattr(Path, "stat", stat_with_old_size)
    result = tool(str(path))
    assert "error" in result


def test_nhi_uses_bounded_parsed_document_without_reopening(monkeypatch, tmp_path: Path) -> None:
    from keeper_manifest.cli._report import nhi_audit as report

    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))
    path = _manifest(tmp_path / "manifest.json")

    def reject_reopen(*args, **kwargs):
        raise AssertionError("report must consume already bounded document")

    monkeypatch.setattr(report, "read_manifest_document", reject_reopen)
    result = nhi_audit(str(path))
    assert "audit-canary" in json.dumps(result)


def test_scanner_proposal_accepts_sarif_without_building_unused_file_plans(monkeypatch, tmp_path: Path) -> None:
    from keeper_manifest.migrate import plan

    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))
    (tmp_path / "small.env").write_text("DB_PASSWORD=synthetic-scanner-canary\n")
    path = tmp_path / "findings.sarif"
    path.write_text(
        json.dumps(
            {
                "runs": [
                    {
                        "results": [
                            {
                                "ruleId": "password",
                                "properties": {"liveness_verified": True},
                                "locations": [
                                    {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": "small.env"},
                                            "region": {"startLine": 1},
                                        }
                                    }
                                ],
                            }
                        ]
                    }
                ]
            }
        )
    )
    calls = []
    original = plan._build_file_plan

    def record_file_plan(*args, **kwargs):
        calls.append(args)
        return original(*args, **kwargs)

    monkeypatch.setattr(plan, "_build_file_plan", record_file_plan)
    result = propose_keeper_ss_migration(str(path))
    assert result["plan_object"]["total_findings"] == 1
    assert calls == []


def test_scanner_proposal_preserves_explicit_root_and_unfenced_opt_out(monkeypatch, tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    outside = _findings(tmp_path / "outside.json")
    monkeypatch.chdir(workspace)
    monkeypatch.delenv("KEEPER_MANIFEST_WORKSPACE_ROOT", raising=False)
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_ALLOW_ANY_PATH", "1")
    assert "error" not in propose_keeper_ss_migration(str(outside))
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(workspace))
    assert "error" in propose_keeper_ss_migration(str(outside))


def test_scanner_proposal_unfenced_opt_out_applies_to_sources_only_without_explicit_root(
    monkeypatch, tmp_path: Path
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    source = tmp_path / "external.env"
    source.write_text("DB_PASSWORD=synthetic\n")
    findings = workspace / "findings.json"
    findings.write_text(
        json.dumps({"findings": [{"file": str(source), "line": 1, "key": "DB_PASSWORD", "liveness_verified": True}]})
    )
    monkeypatch.chdir(workspace)
    monkeypatch.delenv("KEEPER_MANIFEST_WORKSPACE_ROOT", raising=False)
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_ALLOW_ANY_PATH", "1")
    assert "error" not in propose_keeper_ss_migration(str(findings))
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(workspace))
    assert "error" in propose_keeper_ss_migration(str(findings))


def test_b2_08_proposal_tools_accept_workspace_manifest_and_packaged_sample_outside_repo(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """B2-08: propose_rotation/revoke/offboard honor explicit manifest_path + confinement + packaged sample fallback."""
    import yaml

    from keeper_manifest_mcp_server.tools.plan_propose import (
        propose_offboard,
        propose_revoke,
        propose_rotation,
    )

    workspace = tmp_path / "ws"
    workspace.mkdir()
    monkeypatch.chdir(workspace)
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(workspace))
    monkeypatch.delenv("KEEPER_MANIFEST_MCP_MANIFEST", raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_MCP_ALLOW_ANY_PATH", raising=False)

    # 1. Default packaged sample works even when cwd & workspace are outside the repo tree!
    default_rot = propose_rotation("rec.db.prod", "scheduled")
    assert "error" not in default_rot, default_rot
    assert default_rot["plan_object"]["record_uid"] == "rec.db.prod"

    # 2. Explicit outside-workspace manifest_path is rejected without leaking path.
    outside = tmp_path / "outside.yaml"
    outside.write_text(
        yaml.safe_dump(
            {
                "schema": "keeper-vault.v1",
                "principals": [{"uid": "p.out", "name": "Out", "kind": "user"}],
                "records": [{"uid_ref": "rec.out", "title": "Out", "grants": {"users": ["p.out"]}}],
            }
        ),
        encoding="utf-8",
    )
    for denied in (
        propose_rotation("rec.out", "scheduled", manifest_path=str(outside)),
        propose_revoke("p.out", "deprovision", manifest_path=str(outside)),
        propose_offboard("p.out", manifest_path=str(outside)),
    ):
        assert "error" in denied
        assert str(outside) not in json.dumps(denied)

    # 3. Explicit in-workspace manifest_path succeeds for all three tools.
    inside = workspace / "inside.yaml"
    inside.write_text(
        yaml.safe_dump(
            {
                "schema": "keeper-vault.v1",
                "principals": [{"uid": "p.in", "name": "Inside User", "kind": "user"}],
                "records": [{"uid_ref": "rec.in", "title": "Inside Rec", "grants": {"users": ["p.in"]}}],
            }
        ),
        encoding="utf-8",
    )
    assert propose_rotation("rec.in", "scheduled", manifest_path=str(inside))["plan_object"]["record_uid"] == "rec.in"
    assert propose_revoke("p.in", "deprovision", manifest_path=str(inside))["plan_object"]["principal_uid"] == "p.in"
    assert propose_offboard("p.in", manifest_path=str(inside))["plan_object"]["principal_uid"] == "p.in"


def test_b2_09_propose_cyberark_import_rejects_control_chars_in_optional_fields() -> None:
    """B2-09: propose_cyberark_import validates username, folder, and safes with validate_mcp_string."""
    from keeper_manifest_mcp_server.tools.plan_propose import propose_cyberark_import

    for bad_kwargs in (
        {"username": "admin\n--evil"},
        {"folder": "FOLDER\x00BAD"},
        {"safes": "SAFE_A\r\nSAFE_B"},
    ):
        res = propose_cyberark_import("pvwa.internal", **bad_kwargs)
        assert "error" in res
        assert res.get("redacted") is True
