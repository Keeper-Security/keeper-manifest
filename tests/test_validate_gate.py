"""Tests for keeperCMD's public Keeper Manifest adopt-validation hook.

Skipped wholesale if the upstream KeeperCMD bridge module
``keeper_tenant_migrate.integrations.dsk_hooks`` is not installed.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("keeper_tenant_migrate.integrations.dsk_hooks")

from keeper_tenant_migrate import audit as cmd_audit  # noqa: E402
from keeper_tenant_migrate.integrations.dsk_hooks import (  # noqa: E402
    validate_run_dir_for_adopt,
)


def _severity(check: Any) -> str:
    return str(getattr(check.severity, "value", check.severity))


def _write_run_dir(run_dir: Path, inventory: Any) -> Path:
    run_dir.mkdir(exist_ok=True)
    (run_dir / "inventory.json").write_text(json.dumps(inventory), encoding="utf-8")
    (run_dir / "manifest.csv").write_text("source_uid,target_uid\n", encoding="utf-8")
    (run_dir / "records_import.json").write_text("[]\n", encoding="utf-8")
    (run_dir / "records_export").mkdir(exist_ok=True)
    cmd_audit.append_audit_event(
        run_dir / "audit.log",
        {"event": "fixture", "subcommand": "test", "inputs": {}, "outputs": {}, "summary": {}},
    )
    cmd_audit.write_sha256sums(str(run_dir))
    return run_dir


def _inventory() -> dict:
    return {
        "counts": {
            "nodes": 1,
            "teams": 0,
            "roles": 1,
            "shared_folders": 0,
            "records": 0,
            "users": 0,
        },
        "entities": {
            "nodes": [{"name": "Source Co", "isolated": False}],
            "teams": [],
            "roles": [{"name": "Admin", "node": "Source Co"}],
            "users": [],
            "shared_folders": [],
            "records": [],
        },
    }


def test_validate_run_dir_for_adopt_accepts_valid_inventory_only_run_dir(
    tmp_path: Path,
) -> None:
    _write_run_dir(tmp_path, _inventory())

    checks = validate_run_dir_for_adopt(tmp_path)

    assert checks
    assert all(_severity(check) != "FAIL" for check in checks)
    assert any(check.phase == "ref_graph:roles_node" for check in checks)


def test_validate_run_dir_for_adopt_surfaces_inventory_count_mismatches(
    tmp_path: Path,
) -> None:
    inventory = _inventory()
    inventory["counts"]["roles"] = 2
    _write_run_dir(tmp_path, inventory)

    checks = validate_run_dir_for_adopt(tmp_path)

    fail_messages = [check.message for check in checks if _severity(check) == "FAIL"]
    assert any("counts['roles']=2" in message for message in fail_messages)


def test_validate_run_dir_for_adopt_surfaces_missing_entities_dict(tmp_path: Path) -> None:
    _write_run_dir(tmp_path, {"counts": {}})

    checks = validate_run_dir_for_adopt(tmp_path)

    assert any(check.phase == "inventory_only" and _severity(check) == "FAIL" for check in checks)


def test_validate_run_dir_for_adopt_uses_full_validator_when_target_state_is_supplied(
    tmp_path: Path,
) -> None:
    _write_run_dir(tmp_path, _inventory())

    checks = validate_run_dir_for_adopt(
        tmp_path,
        target_state={
            "nodes": [{"name": "Source Co", "isolated": False}],
            "teams": [],
            "roles": [{"name": "Admin", "node": "Source Co"}],
            "users": [],
            "shared_folders": [],
            "records": [],
            "record_types": [],
        },
    )

    assert checks
    assert all(_severity(check) in {"PASS", "SKIP", "WARN"} for check in checks)
