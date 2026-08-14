"""Final BUGS-AND-IMPROVEMENTS schema regressions."""

from __future__ import annotations

from keeper_manifest.core.manifest import load_manifest_string


def test_gateway_notes_field_accepted() -> None:
    manifest = load_manifest_string(
        """\
schema: pam-environment.v1
version: "1"
name: gateway-notes
gateways:
  - uid_ref: gw.notes
    name: Lab Gateway
    mode: reference_existing
    notes: Optional lab note.
""",
        suffix=".yaml",
    )

    assert manifest.gateways[0].notes == "Optional lab note."


def test_pam_config_network_id_accepted() -> None:
    manifest = load_manifest_string(
        """\
schema: pam-environment.v1
version: "1"
name: pam-config-network-id
gateways:
  - uid_ref: gw.lab
    name: Lab Gateway
    mode: reference_existing
pam_configurations:
  - uid_ref: cfg.local
    environment: local
    title: Local PAM Config
    gateway_uid_ref: gw.lab
    network_id: lab-net
""",
        suffix=".yaml",
    )

    assert manifest.pam_configurations[0].network_id == "lab-net"
