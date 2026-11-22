"""Regression tests for 2026-11-21 dogfood Batch 5 fixes:
PY-01/TF-14, MSP-01, PY-15.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from keeper_manifest.cli._report import msp_license, team_roles, vault_health
from keeper_manifest.cli.main import EXIT_CHANGES, EXIT_OK, EXIT_SCHEMA, main


def test_py01_apply_catches_schema_error_cleanly_without_traceback(tmp_path: Path) -> None:
    """PY-01/TF-14: `apply` (without --dry-run) catches SchemaError and exits 2 cleanly."""
    bad = tmp_path / "bad.yaml"
    bad.write_text("schema: keeper-vault.v1\nunexpected_field: true\n", encoding="utf-8")

    runner = CliRunner()
    res = runner.invoke(main, ["--provider", "mock", "apply", str(bad), "--auto-approve"])
    assert res.exit_code == EXIT_SCHEMA, res.output
    assert "Traceback" not in res.output
    assert "validation failed" in res.output.lower()

    res_json = runner.invoke(
        main, ["--provider", "mock", "apply", str(bad), "--auto-approve", "--json"]
    )
    assert res_json.exit_code == EXIT_SCHEMA, res_json.output
    payload = json.loads(res_json.output)
    assert payload["ok"] is False
    assert payload["exit_code"] == EXIT_SCHEMA


def test_py01_validate_json_emits_structured_json_on_schema_error(tmp_path: Path) -> None:
    """PY-01 / RS-08: `validate --json` outputs structured JSON on stdout even on validation errors."""
    bad = tmp_path / "bad.yaml"
    bad.write_text("schema: keeper-vault.v1\nunknown_key: 123\n", encoding="utf-8")

    runner = CliRunner()
    res = runner.invoke(main, ["validate", str(bad), "--json"])
    assert res.exit_code == EXIT_SCHEMA, res.output
    payload = json.loads(res.output)
    assert payload["valid"] is False
    assert payload["ok"] is False
    assert payload["exit_code"] == EXIT_SCHEMA
    assert payload["errors"]


def test_py01_discover_json_stdout_without_output_flag(tmp_path: Path) -> None:
    """PY-01: `discover --json` emits discovered manifest JSON to stdout without requiring -o."""
    inp = tmp_path / "export.json"
    inp.write_text(
        json.dumps(
            {
                "project": "demo",
                "resources": [
                    {"uid": "REC1", "type": "pamMachine", "title": "Web 01"},
                ],
                "users": [],
            }
        ),
        encoding="utf-8",
    )

    runner = CliRunner()
    res = runner.invoke(main, ["discover", "--provider", "mock", "--input", str(inp), "--json"])
    assert res.exit_code == EXIT_OK, res.output
    payload = json.loads(res.output)
    assert payload["schema"] == "pam-environment.v1"
    assert len(payload["resources"]) == 1
    assert payload["resources"][0]["title"] == "Web 01"


def test_msp01_apply_json_plan_skip_summary_and_report_msp_license(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """MSP-01: Python `apply --json`, `plan --json` 6-key summary w/ `skip`, `report msp-license`."""
    manifest = tmp_path / "vault.yaml"
    manifest.write_text(
        "schema: keeper-vault.v1\n"
        "records:\n"
        "  - uid_ref: rec.hello\n"
        "    type: generalNote\n"
        "    title: Hello Note\n"
        "    notes: world\n",
        encoding="utf-8",
    )
    runner = CliRunner()

    plan_res = runner.invoke(main, ["--provider", "mock", "plan", str(manifest), "--json"])
    assert plan_res.exit_code == EXIT_CHANGES, plan_res.output
    plan_data = json.loads(plan_res.output)
    assert set(plan_data["summary"].keys()) == {
        "create",
        "update",
        "delete",
        "conflict",
        "noop",
        "skip",
    }
    assert plan_data["summary"]["create"] == 1
    assert plan_data["summary"]["skip"] == 0

    apply_res = runner.invoke(
        main,
        ["--provider", "mock", "apply", str(manifest), "--auto-approve", "--json"],
    )
    assert apply_res.exit_code == EXIT_OK, apply_res.output
    apply_data = json.loads(apply_res.output)
    assert apply_data["ok"] is True
    assert apply_data["summary"]["create"] == 1
    assert "skip" in apply_data["summary"]
    assert len(apply_data["outcomes"]) == 1

    # report msp-license via mocked runner
    monkeypatch.setattr(
        msp_license.keeper_runner,
        "run_keeper_batch",
        lambda argv, **kw: json.dumps(
            [
                {
                    "mc_enterprise_id": 358193,
                    "mc_enterprise_name": "dogfood-20261121-py",
                    "product_id": "enterprise",
                    "number_of_seats": 25,
                    "number_of_users": 2,
                    "file_plan_type": "STORAGE_1TB",
                    "add_ons": [{"name": "secrets_manager"}],
                }
            ]
        ),
    )
    rep_res = runner.invoke(main, ["--provider", "commander", "report", "msp-license", "--json"])
    assert rep_res.exit_code == EXIT_OK, rep_res.output
    rep_data = json.loads(rep_res.output)
    assert rep_data["command"] == "msp-license"
    assert rep_data["meta"]["managed_company_count"] == 1
    assert rep_data["meta"]["total_allocated_seats"] == 25
    assert rep_data["rows"][0]["name"] == "dogfood-20261121-py"


def test_py15_team_roles_reuses_in_process_session_and_vault_health_ignores_sidecar_and_non_json_sf(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PY-15: `team-roles` shares in-process session; `vault-health` excludes sidecar markers & handles non-JSON list-sf."""
    # 1. vault-health: sidecar/marker records not flagged as orphan; non-JSON list-sf handled gracefully
    list_rows = [
        {
            "record_uid": "SIDECAR_1",
            "title": "km_sidecar_index::enterprise::358193::ent",
            "type": "general",
            "notes": '{"kind": "km_sidecar_index"}',
        },
        {
            "record_uid": "MARKER_1",
            "title": "[keeper-manifest] sharing sidecar",
            "type": "general",
            "custom": [{"label": "keeper_declarative_manager", "value": ["{}"]}],
        },
        {
            "record_uid": "ORPHAN_1",
            "title": "Real Unorganized Record",
            "type": "login",
        },
    ]

    def fake_batch(argv: list[str], **_kw: Any) -> str:
        if argv[0] == "list":
            return json.dumps(list_rows)
        if argv[0] == "list-sf":
            return "No shared folders found."
        return "[]"

    monkeypatch.setattr(vault_health.keeper_runner, "run_keeper_batch", fake_batch)
    report = vault_health.run_vault_health_report(
        shared_threshold=5,
        stale_days=90,
        quiet=False,
        sanitize_uids=False,
    )
    orphan_uids = [
        r["record_uid"] for r in report["records"] if "orphan" in r.get("issues", [])
    ]
    assert orphan_uids == ["ORPHAN_1"]
    assert report["meta"]["observation"]["status"] == "complete"

    # Also non-JSON table text on list-sf degrades gracefully instead of crashing
    def fake_batch_non_json(argv: list[str], **_kw: Any) -> str:
        if argv[0] == "list":
            return json.dumps(list_rows)
        return "Shared Folder UID | Name\n------------------|-----"

    monkeypatch.setattr(vault_health.keeper_runner, "run_keeper_batch", fake_batch_non_json)
    report2 = vault_health.run_vault_health_report(
        shared_threshold=5,
        stale_days=90,
        quiet=False,
        sanitize_uids=False,
    )
    assert report2["meta"]["observation"]["status"] == "partial"
    assert "list-sf" in report2["meta"]["observation"]["degraded_sources"]

    # 2. team-roles: executes both queries inside a single shared session context
    calls: list[list[str]] = []

    def fake_team_roles_batch(argv: list[str], **_kw: Any) -> str:
        calls.append(argv)
        if "-t" in argv:
            return json.dumps(
                [{"team_uid": "T1", "name": "Platform", "node": "Root", "roles": ["Dev"]}]
            )
        return json.dumps(
            [{"role_id": 10, "name": "Dev", "managed_nodes_permissions": []}]
        )

    monkeypatch.setattr(team_roles.keeper_runner, "run_keeper_batch", fake_team_roles_batch)
    tr = team_roles.run_team_roles_report(node=None, quiet=False, sanitize_uids=False)
    assert tr["command"] == "team-roles"
    assert len(tr["rows"]) == 1
    assert tr["rows"][0]["roles"][0]["role_name"] == "Dev"
    assert len(calls) == 2
