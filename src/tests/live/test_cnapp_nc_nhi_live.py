"""Live smoke tests for CNAPP (KC-1290), Notification Center (KA-7597), NHI Audit (KPAM-1776), CyberArk Import (MM-18), USS, and MSP switch-to-mc (+msplab)."""

from __future__ import annotations

import socket
from pathlib import Path
from typing import Any

import pytest

from keeper_manifest.cli._report.nhi_audit import run_nhi_audit_report
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.planner import Plan
from keeper_manifest.migrate.from_cyberark import build_cyberark_import_kwargs
from keeper_manifest.providers._commander_mixins.device_approval import (
    discover_notification_center_approvals,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    apply_cspm_plan,
    discover_cspm,
    discover_nhi,
)
from keeper_manifest.providers.commander_cli import CommanderCliProvider
from keeper_manifest.providers.commander_version import (
    supports_nhi_report_command,
    supports_notification_center_commands,
    supports_pam_cnapp_commands,
    supports_pam_project_cyberark_import,
)


@pytest.mark.live
def test_live_cnapp_notification_center_nhi_audit_uss_and_cyberark(
    keeper_manifest_params: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify Commander 18.1.9 runtime probes, live readback, dry-run apply, and NHI audit on lab tenant."""
    assert supports_pam_cnapp_commands() is True
    assert supports_notification_center_commands() is True
    assert supports_pam_project_cyberark_import() is True
    assert supports_nhi_report_command() is True

    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    setattr(provider, "_params", keeper_manifest_params)
    setattr(provider, "_get_keeper_params", lambda: keeper_manifest_params)
    setattr(provider, "_with_keeper_session_refresh", lambda fn: fn())

    # 1. Notification Center (KA-7597)
    nc_items = discover_notification_center_approvals(keeper_manifest_params)
    assert isinstance(nc_items, list)

    # 2. NHI Report (KPAM-1776) + Unified NHI Audit & Tier Optimization
    nhi_state = discover_nhi(
        provider,
        {"resources": [{"uid_ref": "nhi.smoke.test", "name": "smoke-test", "type": "ai_agent"}]},
    )
    assert isinstance(nhi_state, dict)
    nhi_audit = run_nhi_audit_report(provider=provider, tier_limit=100)
    assert nhi_audit["command"] == "nhi-audit"
    assert nhi_audit["summary"]["includes_ksm_devices"] is True
    assert "tier_compliance" in nhi_audit
    assert "tier_optimization" in nhi_audit

    # 3. PAM CNAPP (KC-1290) readback + dry-run apply
    cspm_state = discover_cspm(
        provider,
        {"cnapp": {"network_uid": "SmokeNonExistentNetUid123", "provider": "wiz"}},
    )
    assert isinstance(cspm_state, dict)
    cspm_plan = Plan(
        manifest_name="smoke-cspm",
        changes=[
            Change(
                kind=ChangeKind.CREATE,
                resource_type="cspm_cnapp_config",
                uid_ref="cnapp.smoke",
                title="cnapp.smoke",
                after={"provider": "wiz", "network_uid": "SmokeNet", "client_id": "cid"},
            )
        ],
    )
    cspm_outcomes = apply_cspm_plan(provider, cspm_plan, dry_run=True)
    assert len(cspm_outcomes) == 1
    assert cspm_outcomes[0].status in ("applied", "dry_run", "would_apply")

    # 4. Universal Secrets Sync (USS) live discovery + dry-run apply
    uss_state = provider.discover_secrets_sync({})
    assert isinstance(uss_state, dict)
    uss_plan = Plan(
        manifest_name="smoke-uss",
        changes=[
            Change(
                kind=ChangeKind.CREATE,
                resource_type="uss_destination",
                uid_ref="uss.smoke",
                title="uss.smoke",
                after={"destination_type": "aws_secrets_manager", "region": "us-east-1"},
            )
        ],
    )
    uss_outcomes = provider.apply_secrets_sync_plan(uss_plan, dry_run=True)
    assert len(uss_outcomes) == 1
    assert uss_outcomes[0].status in ("create", "applied", "dry_run", "would_apply")
    assert uss_outcomes[0].details.get("dry_run") is True

    # 5. CyberArk Import (KC-1246 / MM-18) Commander command parser verification
    # Stub DNS solely for the synthetic internal hostname so the SSRF guard stays intact.
    real_getaddrinfo = socket.getaddrinfo

    def _fake_getaddrinfo(host: str, *args: Any, **kwargs: Any) -> Any:
        if host == "pvwa.smoke.internal":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.42", 0))]
        return real_getaddrinfo(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)
    from keepercommander.commands.pam_import.cyberark_import import CyberArkPAMImportCommand

    cmd = CyberArkPAMImportCommand()
    parser = cmd.get_parser()
    assert parser is not None
    kwargs = build_cyberark_import_kwargs(
        server="pvwa.smoke.internal",
        username="admin",
        safe_filter="ProdSafe",
        dry_run=True,
    )
    assert kwargs["server"] == "pvwa.smoke.internal"
    assert kwargs["safes"] == "ProdSafe"
    assert kwargs["dry_run"] is True
    with pytest.raises(ValueError, match="shared_folder"):
        build_cyberark_import_kwargs(
            server="pvwa.smoke.internal",
            username="admin",
            shared_folder="SharedFolderUid",
            dry_run=True,
        )


@pytest.mark.live
def test_live_msplab_switch_to_mc_round_trip(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify live MSP managed-company discovery and switch-to-mc on +msplab tenant."""
    ksm_cfg = Path.home() / ".keeper" / "ksm-config.json"
    msp_cfg = Path.home() / ".keeper" / "msp-commander-config.json"
    if not ksm_cfg.is_file() or not msp_cfg.is_file():
        pytest.skip("+msplab KSM config not present on host")

    monkeypatch.setenv("KEEPER_MANIFEST_LOGIN_HELPER", "ksm")
    monkeypatch.setenv("KEEPER_MANIFEST_KSM_CREDS_RECORD_UID", "gu9SvWBHRlPsmRhtjvRX9A")
    monkeypatch.setenv("KEEPER_MANIFEST_KSM_CONFIG", str(ksm_cfg))
    monkeypatch.setenv("KEEPER_CONFIG", str(msp_cfg))

    prov = CommanderCliProvider()
    mcs = prov.discover_msp("msplab-smoke")
    assert isinstance(mcs, list)
    assert len(mcs) >= 1

    target_mc = mcs[0].get("mc_enterprise_id") or mcs[0].get("name")
    assert target_mc is not None
    tree = prov.discover_enterprise_for_target_mc(str(target_mc))
    assert isinstance(tree, dict)
    assert "nodes" in tree
    assert "roles" in tree
    assert len(tree.get("nodes", [])) >= 1
