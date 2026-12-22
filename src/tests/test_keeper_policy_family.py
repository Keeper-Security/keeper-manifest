from __future__ import annotations

import sys
import types

import pytest

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.models_policy import PasswordPolicy, PolicyManifestV1, compute_policy_diff
from keeper_manifest.core.planner import build_plan
from keeper_manifest.core.schema import load_schema_for_family
from keeper_manifest.providers.commander_cli import CommanderCliProvider
from keeper_manifest.providers.mock import MockProvider


def _policy_manifest() -> PolicyManifestV1:
    return PolicyManifestV1(
        name="keeper-policy",
        password_policies=(
            PasswordPolicy(
                uid_ref="policy.password.admin",
                name="Admin password minimum",
                role_uid_ref="keeper-enterprise:roles:Admins",
                min_length=20,
                min_digits=2,
            ),
        ),
    )


def test_keeper_policy_schema_loads() -> None:
    blob = load_schema_for_family("keeper-policy.v1")

    assert blob["title"]
    assert blob["properties"]["schema"]["const"] == "keeper-policy.v1"
    assert blob["x-keeper-live-proof"]["status"] in (
        "partial",
        "wired",
        "partial-live",
        "live-proven",
        "supported",
    )


def test_keeper_policy_dry_run_produces_plan() -> None:
    changes = compute_policy_diff(_policy_manifest(), live=None, manifest_name="keeper-policy")
    plan = build_plan("keeper-policy", changes, [change.uid_ref or "" for change in changes])

    outcomes = MockProvider("keeper-policy").apply_policy_plan(plan, dry_run=True)

    assert [change.kind for change in plan.changes] == [ChangeKind.CREATE]
    assert outcomes[0].action == "create"
    assert outcomes[0].details["dry_run"] is True
    assert outcomes[0].uid_ref == "policy.password.admin"


def test_keeper_policy_apply_raises_capability_error_without_live(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    commands_mod = types.ModuleType("keepercommander.commands")
    enterprise_mod = types.ModuleType("keepercommander.commands.enterprise")
    monkeypatch.setitem(sys.modules, "keepercommander.commands", commands_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.enterprise", enterprise_mod)

    changes = compute_policy_diff(_policy_manifest(), live=None, manifest_name="keeper-policy")
    plan = build_plan("keeper-policy", changes, [change.uid_ref or "" for change in changes])
    provider = CommanderCliProvider.__new__(CommanderCliProvider)

    with pytest.raises(CapabilityError) as exc_info:
        provider.apply_policy_plan(plan, dry_run=False)

    assert "EnterpriseRoleCommand" in exc_info.value.reason


def test_ai_agent_access_geo_ip_and_2fa_audit_policies_validate_and_map() -> None:
    from keeper_manifest.core.models_policy import (
        AI_AGENT_ACCESS_POLICY,
        IP_ALLOWLIST_POLICY,
        TWO_FA_POLICY,
        commander_enforcement_flags_for_policy,
        load_policy_manifest,
    )
    from keeper_manifest.core.schema import SchemaError

    doc = {
        "schema": "keeper-policy.v1",
        "name": "ai-and-geo-policy",
        "ai_agent_access_policies": [
            {
                "uid_ref": "policy.ai.default",
                "name": "ai-default",
                "role_uid_ref": "role.devs",
                "allow_ai_agent_access": True,
                "restrict_mcp_beta_tools": True,
                "restrict_mcp_delete_secrets": True,
                "restrict_mcp_launch_connections": False,
                "restrict_mcp_pam_credential_rotation": True,
                "restrict_mcp_pam_database_queries": True,
                "restrict_mcp_pam_remote_command": True,
                "restrict_mcp_pam_resource_access": False,
                "restrict_mcp_pam_settings": True,
                "restrict_mcp_property_file_write": True,
                "restrict_mcp_record_share": True,
                "restrict_mcp_secret_create": False,
                "restrict_mcp_secret_read": False,
                "restrict_mcp_share_folders": True,
                "restrict_keeperai_auto_fill": "disable",
            }
        ],
        "ip_allowlist_policies": [
            {
                "uid_ref": "policy.ip.geo",
                "name": "ip-geo",
                "role_uid_ref": "role.devs",
                "ip_gold_list": ["203.0.113.0/24"],
                "country_list": "ALLOW,US,DE",
            }
        ],
        "two_fa_policies": [
            {
                "uid_ref": "policy.2fa.audit",
                "name": "2fa-audit",
                "role_uid_ref": "role.devs",
                "exclude_2fa_security_audit": True,
                "exclude_2fa_security_audit_passkey": True,
                "exclude_2fa_security_audit_password": False,
                "exclude_2fa_security_audit_sso": True,
            }
        ],
    }

    manifest = load_policy_manifest(doc)
    assert len(manifest.ai_agent_access_policies) == 1

    ai_flags = commander_enforcement_flags_for_policy(
        AI_AGENT_ACCESS_POLICY, manifest.ai_agent_access_policies[0].to_dict()
    )
    assert len(ai_flags) == 15
    assert "allow_ai_agent_access:true" in ai_flags
    assert "restrict_mcp_property_file_write:true" in ai_flags
    assert "restrict_keeperai_auto_fill:disable" in ai_flags

    ip_flags = commander_enforcement_flags_for_policy(
        IP_ALLOWLIST_POLICY, manifest.ip_allowlist_policies[0].to_dict()
    )
    assert "ip_gold_list:203.0.113.0/24" in ip_flags
    assert "country_list:ALLOW,US,DE" in ip_flags

    tfa_flags = commander_enforcement_flags_for_policy(
        TWO_FA_POLICY, manifest.two_fa_policies[0].to_dict()
    )
    assert "exclude_2fa_security_audit:true" in tfa_flags
    assert "exclude_2fa_security_audit_passkey:true" in tfa_flags
    assert "exclude_2fa_security_audit_password:false" in tfa_flags
    assert "exclude_2fa_security_audit_sso:true" in tfa_flags

    bad_doc = {
        "schema": "keeper-policy.v1",
        "name": "bad-country",
        "ip_allowlist_policies": [
            {
                "uid_ref": "policy.ip.bad",
                "name": "bad",
                "role_uid_ref": "role.devs",
                "country_list": "DENY,USA",
            }
        ],
    }
    with pytest.raises(SchemaError):
        load_policy_manifest(bad_doc)

    # Diff & mock dry-run
    changes = compute_policy_diff(manifest, live=None, manifest_name="ai-and-geo-policy")
    assert len(changes) == 3
    plan = build_plan("ai-and-geo-policy", changes, [c.uid_ref or "" for c in changes])
    outcomes = MockProvider("ai-and-geo-policy").apply_policy_plan(plan, dry_run=True)
    assert len(outcomes) == 3
    assert all(o.action == "create" for o in outcomes)


def test_ai_agent_access_enforcement_live_dict_readback() -> None:
    from keeper_manifest.core.models_policy import load_policy_manifest

    manifest = load_policy_manifest(
        {
            "schema": "keeper-policy.v1",
            "name": "ai-readback",
            "ai_agent_access_policies": [
                {
                    "uid_ref": "policy.ai.1",
                    "name": "ai-1",
                    "role_uid_ref": "role.devs",
                    "role_id": "42",
                    "allow_ai_agent_access": True,
                    "restrict_mcp_delete_secrets": True,
                }
            ],
        }
    )
    live = {"42": {"allow_ai_agent_access": True, "restrict_mcp_delete_secrets": False}}
    changes = compute_policy_diff(manifest, live=live, manifest_name="ai-readback")
    assert len(changes) == 1
    assert changes[0].kind == ChangeKind.UPDATE
    assert changes[0].before["restrict_mcp_delete_secrets"] is False
    assert changes[0].after["restrict_mcp_delete_secrets"] is True
