"""Focused tests for low-coverage extended PAM Commander helper branches."""

from __future__ import annotations

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers._commander.pam_extended import (
    _pam_extended_clean_ref,
    _pam_extended_command_spec,
    _pam_extended_config_uid,
    _pam_extended_first_ref,
    _pam_extended_rule_pattern,
    _pam_extended_rule_type,
    _pam_extended_schedule_cron,
)


def _change(
    *,
    kind: ChangeKind = ChangeKind.CREATE,
    resource_type: str = "pam_extended_discovery_rule",
    before: dict[str, object] | None = None,
    after: dict[str, object] | None = None,
) -> Change:
    return Change(
        kind=kind,
        uid_ref="disc.ssh",
        resource_type=resource_type,
        title="SSH hosts",
        before=before or {},
        after=after or {},
    )


def test_pam_extended_ref_helpers_strip_known_prefixes_and_pick_first_value() -> None:
    assert _pam_extended_clean_ref("keeper-vault:records:REC_UID") == "REC_UID"
    assert _pam_extended_clean_ref("keeper-pam-extended:resources:res.db") == "res.db"
    assert _pam_extended_first_ref(["", None, "keeper-pam-extended:gateway_configs:cfg"]) == "cfg"
    assert _pam_extended_first_ref([]) is None


def test_pam_extended_config_uid_uses_rule_fallbacks_and_errors_when_absent() -> None:
    assert (
        _pam_extended_config_uid(_change(after={"scan_network": "10.0.0.0/24"}), rule=True)
        == "10.0.0.0/24"
    )
    assert (
        _pam_extended_config_uid(
            _change(after={"credential_uid_ref": "keeper-vault:records:CRED"}),
            rule=True,
        )
        == "CRED"
    )
    assert (
        _pam_extended_config_uid(_change(after={"resource_uid_refs": ["keeper-vault:records:REC"]}))
        == "REC"
    )

    with pytest.raises(CapabilityError, match="requires a PAM configuration UID"):
        _pam_extended_config_uid(_change(after={}))


def test_pam_extended_schedule_cron_reads_nested_schedule_and_errors_when_missing() -> None:
    assert _pam_extended_schedule_cron(_change(after={"cron_expr": "0 2 * * *"})) == "0 2 * * *"
    assert (
        _pam_extended_schedule_cron(_change(after={"schedule": {"cron": "0 3 * * *"}}))
        == "0 3 * * *"
    )

    with pytest.raises(CapabilityError, match="requires cron_expr"):
        _pam_extended_schedule_cron(_change(after={"schedule": {}}))


def test_pam_extended_rule_type_and_pattern_fallbacks() -> None:
    assert _pam_extended_rule_type(_change(after={"type": "database"})) == "db"
    assert _pam_extended_rule_type(_change(after={"protocol": "rdp"})) == "machine"
    assert _pam_extended_rule_type(_change(after={})) == "machine"
    assert (
        _pam_extended_rule_pattern(_change(after={"target_cidr": "10.0.0.0/24"})) == "10.0.0.0/24"
    )
    assert _pam_extended_rule_pattern(_change(after={})) == "*"


def test_pam_extended_command_spec_create_update_delete_and_error_edges() -> None:
    create = _change(
        after={
            "name": "SSH hosts",
            "gateway_uid_ref": "keeper-pam-extended:gateway_configs:GW",
            "config_uid_ref": "keeper-pam-extended:gateway_configs:CFG",
            "target_cidr": "10.0.0.0/24",
            "protocol": "ssh",
            "rule_action": "invalid-action",
            "priority": "4",
        }
    )
    module_name, class_name, kwargs, argv = _pam_extended_command_spec(create)
    assert module_name == "keepercommander.commands.discoveryrotation"
    assert class_name == "PAMGatewayActionDiscoverRuleAddCommand"
    assert kwargs["gateway"] == "GW"
    assert kwargs["configuration_uid"] == "CFG"
    assert kwargs["rule_action"] == "add"
    assert kwargs["priority"] == 4
    assert "recordType == 'pamMachine'" in kwargs["statement"]
    assert argv[:5] == ["pam", "action", "discover", "rule", "add"]

    update = _change(
        kind=ChangeKind.UPDATE,
        after={
            "name": "SSH hosts",
            "gateway_uid_ref": "GW",
            "rule_id": "RULE-1",
            "scan_network": "10.0.1.0/24",
            "priority": "2",
        },
    )
    module_name, class_name, kwargs, argv = _pam_extended_command_spec(update)
    assert module_name == "keepercommander.commands.discover.rule_update"
    assert class_name == "PAMGatewayActionDiscoverRuleUpdateCommand"
    assert kwargs["rule_id"] == "RULE-1"
    assert kwargs["priority"] == 2
    assert "10.0.1.0/24" in kwargs["statement"]
    assert "--rule-id" in argv

    delete = _change(
        kind=ChangeKind.DELETE,
        before={"name": "SSH hosts", "gateway_uid_ref": "GW", "config_uid_ref": "CFG"},
    )
    _, class_name, kwargs, argv = _pam_extended_command_spec(delete)
    assert class_name == "PAMGatewayActionDiscoverRuleRemoveCommand"
    assert kwargs == {"gateway": "GW", "name": "SSH hosts", "configuration_uid": "CFG"}
    assert argv[-2:] == ["--configuration-uid", "CFG"]

    with pytest.raises(CapabilityError, match="upstream-gap"):
        _pam_extended_command_spec(
            _change(resource_type="pam_extended_rotation_schedule", after={"name": "Nightly"})
        )

    with pytest.raises(CapabilityError, match="not supported"):
        _pam_extended_command_spec(_change(resource_type="pam_extended_service_mapping"))


def test_pam_extended_command_spec_rejects_statementless_rule() -> None:
    with pytest.raises(CapabilityError, match="target_cidr"):
        _pam_extended_command_spec(_change(after={"name": "No target", "gateway_uid_ref": "GW"}))
