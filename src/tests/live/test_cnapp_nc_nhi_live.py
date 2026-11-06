"""Live smoke tests for CNAPP (KC-1290), Notification Center (KA-7597), NHI (KPAM-1776), and CyberArk Import (MM-18)."""

from __future__ import annotations

from typing import Any

import pytest

from keeper_manifest.providers._commander_mixins.device_approval import (
    discover_notification_center_approvals,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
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
def test_live_cnapp_notification_center_nhi_and_cyberark_smoke(
    keeper_manifest_params: Any,
) -> None:
    """Verify Commander 18.1.9 runtime probes and live readback on lab tenant."""
    assert supports_pam_cnapp_commands() is True
    assert supports_notification_center_commands() is True
    assert supports_pam_project_cyberark_import() is True
    assert supports_nhi_report_command() is True

    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    setattr(provider, "_params", keeper_manifest_params)
    setattr(provider, "_get_keeper_params", lambda: keeper_manifest_params)
    setattr(provider, "_with_keeper_session_refresh", lambda fn: fn())

    nc_items = discover_notification_center_approvals(keeper_manifest_params)
    assert isinstance(nc_items, list)

    nhi_state = discover_nhi(
        provider,
        {"resources": [{"uid_ref": "nhi.smoke.test", "name": "smoke-test", "type": "ai_agent"}]},
    )
    assert isinstance(nhi_state, dict)

    cspm_state = discover_cspm(
        provider,
        {"cnapp": {"network_uid": "SmokeNonExistentNetUid123", "provider": "wiz"}},
    )
    assert isinstance(cspm_state, dict)
