from __future__ import annotations

import pytest

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers._commander_mixins.enterprise import _EnterpriseMixin
from keeper_manifest.providers._commander_mixins.integrations import _discover_command_rows
from keeper_manifest.providers._commander_mixins.rotation import _RotationMixin
from keeper_manifest.providers._commander_mixins.siem import _SiemMixin
from keeper_manifest.providers._commander_mixins.tunnel import _TunnelMixin
from keeper_manifest.providers._commander_mixins.workflow_epm import _WorkflowEpmMixin


def test_integrations_discovery_missing_commander_raises_capability_error() -> None:
    with pytest.raises(CapabilityError):
        _discover_command_rows(
            object(),
            module_name="keepercommander.commands.definitely_missing",
            command_name="MissingCommand",
            kwargs={"format": "json"},
            headers=("id",),
        )


@pytest.mark.parametrize(
    ("mixin", "method_name", "manifest"),
    [
        (_RotationMixin(), "discover_rotation_policies", {"policies": [{"applies_to": ["UID"]}]}),
        (_SiemMixin(), "discover_siem_alerts", {}),
        (_EnterpriseMixin(), "discover_scim_endpoints", {}),
        (_TunnelMixin(), "discover_tunnel_configs", {}),
        (_WorkflowEpmMixin(), "discover_policies", {}),
        (_WorkflowEpmMixin(), "discover_saas_rotation", {"gateways": [{"gateway_uid": "GW"}]}),
    ],
)
def test_commander_discovery_methods_fail_closed_on_missing_session(
    mixin: object, method_name: str, manifest: object
) -> None:
    with pytest.raises(CapabilityError):
        getattr(mixin, method_name)(manifest)
