"""Isolated unit tests for 13 keeperCMD `dsk_hooks` symbols not yet covered by unit tests.

All tests use a minimal synthetic run-dir built with the same helper as
``test_cmd_artifacts.py``.  Each test imports exactly the symbol under
test and asserts the return type (and key invariants) are correct.

The module is guarded by ``pytest.importorskip`` so CI environments
without ``keeper_tenant_migrate`` installed simply skip the whole file.
"""

from __future__ import annotations

import json
from collections.abc import Generator
from pathlib import Path

import pytest

ktm = pytest.importorskip("keeper_tenant_migrate")

from keeper_tenant_migrate import audit as cmd_audit  # noqa: E402
from keeper_tenant_migrate.integrations.dsk_hooks import (  # noqa: E402
    EnterpriseState,
    HealthCheck,
    MspState,
    ProductDependencyMap,
    VaultSharingState,
    get_audit_chain_tail,
    get_compliance_evidence,
    get_enterprise_state,
    get_msp_context_state,
    get_vault_sharing_state,
    list_keeper_product_dependencies,
    run_static_health_checks,
    stream_compliance_evidence_for_siem,
)

# ---------------------------------------------------------------------------
# Fixture helpers
# ---------------------------------------------------------------------------


def _inventory(
    *,
    include_sf: bool = False,
    include_records: bool = False,
    is_msp: bool = False,
) -> dict:
    inv: dict = {
        "captured_at": "2026-05-11T10:00:00Z",
        "counts": {
            "nodes": 1,
            "teams": 1,
            "roles": 1,
            "shared_folders": 0,
            "records": 0,
            "users": 1,
        },
        "entities": {
            "nodes": [{"name": "Acme Corp", "isolated": False}],
            "teams": [{"name": "ops", "node": "Acme Corp"}],
            "roles": [
                {
                    "name": "Admin",
                    "node": "Acme Corp",
                    "teams": ["ops"],
                    "users": ["alice@acme.example"],
                }
            ],
            "users": [
                {
                    "email": "alice@acme.example",
                    "node": "Acme Corp",
                    "teams": ["ops"],
                    "roles": ["Admin"],
                }
            ],
            "shared_folders": [],
            "records": [],
        },
    }
    if include_sf:
        sf = {
            "uid": "SF001",
            "name": "Finance",
            "users": [{"username": "alice@acme.example", "manage_records": True}],
            "teams": [{"team_name": "ops", "manage_users": False}],
        }
        inv["entities"]["shared_folders"] = [sf]
        inv["counts"]["shared_folders"] = 1
    if include_records:
        inv["entities"]["records"] = [
            {
                "uid": "REC001",
                "title": "My server",
                "record_type": "login",
                "direct_shares": [{"username": "alice@acme.example", "can_share": False}],
            }
        ]
        inv["counts"]["records"] = 1
    if is_msp:
        inv["is_msp"] = True
        inv["msp_name"] = "Acme MSP"
        inv["entities"]["managed_companies"] = [
            {"uid": "MC1", "name": "Child Co", "node_count": 1, "user_count": 2}
        ]
    return inv


def _write_run_dir(run_dir: Path, inventory: dict | None = None) -> Path:
    """Minimal run-dir identical to the pattern used in test_cmd_artifacts.py."""
    run_dir.mkdir(exist_ok=True)
    (run_dir / "inventory.json").write_text(json.dumps(inventory or _inventory()), encoding="utf-8")
    (run_dir / "manifest.csv").write_text("source_uid,target_uid\n", encoding="utf-8")
    (run_dir / "records_import.json").write_text("[]\n", encoding="utf-8")
    (run_dir / "records_export").mkdir(exist_ok=True)
    cmd_audit.append_audit_event(
        run_dir / "audit.log",
        {
            "event": "fixture",
            "subcommand": "test",
            "inputs": {},
            "outputs": {},
            "summary": {},
        },
    )
    cmd_audit.write_sha256sums(str(run_dir))
    return run_dir


# ---------------------------------------------------------------------------
# Tests for the 13 symbols
# ---------------------------------------------------------------------------


# --- get_audit_chain_tail ---------------------------------------------------


def test_get_audit_chain_tail_returns_dict(tmp_path: Path) -> None:
    _write_run_dir(tmp_path)

    tail = get_audit_chain_tail(tmp_path)

    assert isinstance(tail, dict)
    # The audit log has at least one event written by _write_run_dir, so the
    # chain tail must be non-empty.
    assert tail != {}
    assert "event" in tail


def test_get_audit_chain_tail_has_signature_key(tmp_path: Path) -> None:
    _write_run_dir(tmp_path)

    tail = get_audit_chain_tail(tmp_path)

    # HMAC-chained audit log always has a ``signature`` for Keeper Manifest to use as
    # ``prev_hash`` when extending the chain.
    assert "signature" in tail


# --- get_enterprise_state ---------------------------------------------------


def test_get_enterprise_state_returns_enterprise_state(tmp_path: Path) -> None:
    _write_run_dir(tmp_path)

    state = get_enterprise_state(tmp_path)

    assert isinstance(state, EnterpriseState)


def test_get_enterprise_state_nodes_teams_roles_populated(tmp_path: Path) -> None:
    _write_run_dir(tmp_path)

    state = get_enterprise_state(tmp_path)

    assert len(state.nodes) == 1
    assert state.nodes[0]["name"] == "Acme Corp"
    assert len(state.teams) == 1
    assert len(state.roles) == 1


def test_get_enterprise_state_role_memberships(tmp_path: Path) -> None:
    _write_run_dir(tmp_path)

    state = get_enterprise_state(tmp_path)

    # The fixture role has one team and one user
    assert len(state.role_team_memberships) == 1
    assert state.role_team_memberships[0]["role"] == "Admin"
    assert state.role_team_memberships[0]["team"] == "ops"

    assert len(state.role_user_memberships) == 1
    assert state.role_user_memberships[0]["role"] == "Admin"
    assert state.role_user_memberships[0]["user_email"] == "alice@acme.example"


# --- EnterpriseState (dataclass) -------------------------------------------


def test_enterprise_state_is_frozen_dataclass() -> None:
    es = EnterpriseState(
        nodes=[{"name": "N"}],
        teams=[],
        roles=[],
        role_team_memberships=[],
        role_user_memberships=[],
    )
    assert isinstance(es, EnterpriseState)
    with pytest.raises((AttributeError, TypeError)):
        es.nodes = []  # type: ignore[misc]


# --- get_vault_sharing_state -----------------------------------------------


def test_get_vault_sharing_state_returns_vault_sharing_state(tmp_path: Path) -> None:
    _write_run_dir(tmp_path, inventory=_inventory(include_sf=True, include_records=True))

    state = get_vault_sharing_state(tmp_path)

    assert isinstance(state, VaultSharingState)


def test_get_vault_sharing_state_sf_memberships(tmp_path: Path) -> None:
    _write_run_dir(tmp_path, inventory=_inventory(include_sf=True))

    state = get_vault_sharing_state(tmp_path)

    assert len(state.shared_folders) == 1
    assert state.shared_folders[0]["uid"] == "SF001"
    assert len(state.sf_user_memberships) == 1
    assert state.sf_user_memberships[0]["username"] == "alice@acme.example"
    assert len(state.sf_team_memberships) == 1
    assert state.sf_team_memberships[0]["team_name"] == "ops"


def test_get_vault_sharing_state_record_direct_shares(tmp_path: Path) -> None:
    _write_run_dir(tmp_path, inventory=_inventory(include_records=True))

    state = get_vault_sharing_state(tmp_path)

    assert len(state.record_direct_shares) == 1
    assert state.record_direct_shares[0]["record_uid"] == "REC001"
    assert state.record_direct_shares[0]["username"] == "alice@acme.example"


# --- VaultSharingState (dataclass) -----------------------------------------


def test_vault_sharing_state_is_frozen_dataclass() -> None:
    vss = VaultSharingState(
        shared_folders=[],
        sf_user_memberships=[],
        sf_team_memberships=[],
        record_direct_shares=[],
    )
    assert isinstance(vss, VaultSharingState)
    with pytest.raises((AttributeError, TypeError)):
        vss.shared_folders = []  # type: ignore[misc]


# --- get_compliance_evidence ------------------------------------------------


def test_get_compliance_evidence_returns_path(tmp_path: Path) -> None:
    _write_run_dir(tmp_path)

    out = get_compliance_evidence(tmp_path)

    assert isinstance(out, Path)
    assert out.exists()
    assert out.stat().st_size > 0


def test_get_compliance_evidence_json_lines_format(tmp_path: Path) -> None:
    _write_run_dir(tmp_path)
    dest = tmp_path / "evidence.ndjson"

    out = get_compliance_evidence(tmp_path, fmt="json-lines", output_path=dest)

    assert out == dest.resolve()
    # Each line must be valid JSON
    for line in dest.read_text(encoding="utf-8").splitlines():
        if line.strip():
            json.loads(line)


# --- run_static_health_checks -----------------------------------------------


def test_run_static_health_checks_returns_list_of_health_checks() -> None:
    results = run_static_health_checks()

    assert isinstance(results, list)
    assert len(results) >= 1
    assert all(isinstance(r, HealthCheck) for r in results)


def test_run_static_health_checks_status_values_valid() -> None:
    results = run_static_health_checks()

    for check in results:
        assert check.status in {"PASS", "SKIP", "FAIL"}, (
            f"unexpected status {check.status!r} for check {check.name!r}"
        )
        assert isinstance(check.name, str) and check.name
        assert isinstance(check.detail, str)


# --- HealthCheck (dataclass) ------------------------------------------------


def test_health_check_is_frozen_dataclass() -> None:
    hc = HealthCheck(name="test_check", status="PASS", detail="all good")
    assert hc.name == "test_check"
    assert hc.status == "PASS"
    with pytest.raises((AttributeError, TypeError)):
        hc.status = "FAIL"  # type: ignore[misc]


# --- get_msp_context_state --------------------------------------------------


def test_get_msp_context_state_returns_msp_state(tmp_path: Path) -> None:
    _write_run_dir(tmp_path)

    state = get_msp_context_state(tmp_path)

    assert isinstance(state, MspState)


def test_get_msp_context_state_non_msp_run(tmp_path: Path) -> None:
    _write_run_dir(tmp_path)

    state = get_msp_context_state(tmp_path)

    assert state.is_msp_run is False
    assert state.source_msp_name == ""
    assert state.managed_companies == []


def test_get_msp_context_state_msp_inventory(tmp_path: Path) -> None:
    _write_run_dir(tmp_path, inventory=_inventory(is_msp=True))

    state = get_msp_context_state(tmp_path)

    assert state.is_msp_run is True
    assert state.source_msp_name == "Acme MSP"
    assert len(state.managed_companies) == 1
    assert state.managed_companies[0]["name"] == "Child Co"


# --- MspState (dataclass) --------------------------------------------------


def test_msp_state_is_frozen_dataclass() -> None:
    ms = MspState(
        is_msp_run=False,
        source_msp_name="",
        target_mc_uid="",
        managed_companies=[],
    )
    assert isinstance(ms, MspState)
    with pytest.raises((AttributeError, TypeError)):
        ms.is_msp_run = True  # type: ignore[misc]


# --- stream_compliance_evidence_for_siem ------------------------------------


def test_stream_compliance_evidence_for_siem_is_generator(tmp_path: Path) -> None:
    _write_run_dir(tmp_path)

    gen = stream_compliance_evidence_for_siem(tmp_path)

    assert isinstance(gen, Generator) or hasattr(gen, "__next__")


def test_stream_compliance_evidence_for_siem_yields_strings(tmp_path: Path) -> None:
    _write_run_dir(tmp_path)

    lines = list(stream_compliance_evidence_for_siem(tmp_path, fmt="cef"))

    assert len(lines) >= 1
    for line in lines:
        assert isinstance(line, str)


def test_stream_compliance_evidence_for_siem_json_lines(tmp_path: Path) -> None:
    _write_run_dir(tmp_path)

    lines = list(stream_compliance_evidence_for_siem(tmp_path, fmt="json-lines"))

    for line in lines:
        json.loads(line)  # each yielded item must be valid JSON


# --- list_keeper_product_dependencies ---------------------------------------


def test_list_keeper_product_dependencies_returns_product_dependency_map(
    tmp_path: Path,
) -> None:
    _write_run_dir(tmp_path)

    dep_map = list_keeper_product_dependencies(tmp_path)

    assert isinstance(dep_map, ProductDependencyMap)


def test_list_keeper_product_dependencies_enterprise_detected(tmp_path: Path) -> None:
    _write_run_dir(tmp_path)

    dep_map = list_keeper_product_dependencies(tmp_path)

    # Our fixture has nodes/teams/roles → enterprise is always required
    assert dep_map.requires_enterprise is True
    assert dep_map.requires_pam is False
    assert dep_map.requires_msp is False


def test_list_keeper_product_dependencies_msp_detected(tmp_path: Path) -> None:
    _write_run_dir(tmp_path, inventory=_inventory(is_msp=True))

    dep_map = list_keeper_product_dependencies(tmp_path)

    assert dep_map.requires_msp is True


def test_list_keeper_product_dependencies_shared_folders_detected(
    tmp_path: Path,
) -> None:
    _write_run_dir(tmp_path, inventory=_inventory(include_sf=True))

    dep_map = list_keeper_product_dependencies(tmp_path)

    assert dep_map.requires_shared_folders is True


def test_list_keeper_product_dependencies_records_detected(tmp_path: Path) -> None:
    _write_run_dir(tmp_path, inventory=_inventory(include_records=True))

    dep_map = list_keeper_product_dependencies(tmp_path)

    assert dep_map.requires_records is True


# --- ProductDependencyMap (dataclass) ---------------------------------------


def test_product_dependency_map_is_frozen_dataclass() -> None:
    pdm = ProductDependencyMap(
        requires_pam=False,
        requires_msp=False,
        requires_enterprise=True,
        requires_shared_folders=False,
        requires_records=False,
        notes=[],
    )
    assert isinstance(pdm, ProductDependencyMap)
    with pytest.raises((AttributeError, TypeError)):
        pdm.requires_pam = True  # type: ignore[misc]
