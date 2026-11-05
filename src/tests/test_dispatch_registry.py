from keeper_manifest.cli._dispatch import DispatchRegistry, apply_dispatch, plan_dispatch
from keeper_manifest.cli._dispatch.registry import (
    _APPLY_DISPATCH,
    _APPLY_DISPATCH_ORDER,
    _PLAN_DISPATCH,
    _PLAN_DISPATCH_ORDER,
)

EXPECTED_PLAN_KEYS = {
    "pam",
    "vault",
    "msp",
    "sharing",
    "identity",
    "ksm",
    "events",
    "pam_extended",
    "epm",
    "epm_policy",
    "policy",
    "admin_bootstrap",
    "terraform",
    "k8s_eso",
    "siem",
    "rotation",
    "jit",
    "scim",
    "enterprise",
    "enterprise_api_key",
    "nhi",
    "ai_agent",
    "agentic_skill_policy",
    "agent_memory_policy",
    "mcp_allowlist",
    "privileged_access",
    "workflow",
    "saas_rotation",
    "secrets_sync",
    "email",
    "ai_act",
    "ai_policy",
    "ai_token",
    "cmmc",
    "dora",
    "pqc",
    "itsm_gate",
    "slack_gate",
    "mcp_binding",
    "spiffe",
    "workflow_gate",
    "trust_chain",
    "connection_profile_m",
    "db_access",
    "gateway_ha",
    "tunnel_m",
    "pipeline_env",
    "cloud_jit",
    "compliance_m",
    "cspm",
    "evidence_stream",
    "secret_scanner",
    "keeper_drive_m",
    "agent_kit_m",
    "device_approval",
    "automator",
}

EXPECTED_APPLY_KEYS = {
    "msp",
    "identity",
    "jit",
    "rotation",
    "ksm",
    "scim",
    "enterprise",
    "enterprise_api_key",
    "admin_bootstrap",
    "pam_extended",
    "epm",
    "nhi",
    "ai_agent",
    "agentic_skill_policy",
    "agent_memory_policy",
    "mcp_allowlist",
    "privileged_access",
    "workflow",
    "saas_rotation",
    "secrets_sync",
    "email",
    "events",
    "siem",
    "epm_policy",
    "policy",
    "ai_act",
    "ai_policy",
    "ai_token",
    "cmmc",
    "dora",
    "pqc",
    "itsm_gate",
    "slack_gate",
    "mcp_binding",
    "spiffe",
    "workflow_gate",
    "trust_chain",
    "connection_profile_m",
    "db_access",
    "gateway_ha",
    "tunnel_m",
    "pipeline_env",
    "cloud_jit",
    "compliance_m",
    "cspm",
    "evidence_stream",
    "secret_scanner",
    "keeper_drive_m",
    "agent_kit_m",
    "k8s_eso",
    "terraform",
    "device_approval",
    "automator",
}


def test_dispatch_registry_has_expected_keys() -> None:
    registry = DispatchRegistry()

    assert set(registry.plan_order) == EXPECTED_PLAN_KEYS
    assert set(registry.apply_order) == EXPECTED_APPLY_KEYS
    assert plan_dispatch == registry.plan_dispatch
    assert apply_dispatch == registry.apply_dispatch


def test_plan_dispatch_order_has_no_duplicates() -> None:
    assert len(_PLAN_DISPATCH_ORDER) == len(set(_PLAN_DISPATCH_ORDER))


def test_apply_dispatch_order_has_no_duplicates() -> None:
    assert len(_APPLY_DISPATCH_ORDER) == len(set(_APPLY_DISPATCH_ORDER))


def test_plan_dispatch_entries_are_ordered() -> None:
    assert set(_PLAN_DISPATCH) <= set(_PLAN_DISPATCH_ORDER)


def test_apply_dispatch_entries_are_ordered() -> None:
    assert set(_APPLY_DISPATCH) <= set(_APPLY_DISPATCH_ORDER)
