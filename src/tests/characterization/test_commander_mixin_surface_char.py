"""Characterization tests for Commander mixin dispatch surface."""

from __future__ import annotations

import inspect

from keeper_manifest.providers import _commander_mixins as mixins
from keeper_manifest.providers.commander_cli import CommanderCliProvider

EXPECTED_MIXIN_PUBLIC_METHODS = {
    "_TransportMixin": ["batch_commands_scope"],
    "_PamCoreMixin": [
        "discover",
        "discover_trashed_records",
        "discover_managed_companies",
        "discover_ksm_state",
        "discover_enterprise",
        "discover_enterprise_for_target_mc",
        "unsupported_capabilities",
        "check_tenant_bindings",
        "apply_plan",
        "export_pam_project_json",
    ],
    "_VaultMixin": [],
    "_SharingMixin": [],
    "_KsmMixin": [
        "discover_ksm_state",
        "apply_ksm_plan",
        "ksm_app_remove",
        "ksm_app_share_update",
        "ksm_app_share_remove",
        "ksm_app_share_add",
        "ksm_client_edit",
        "ksm_client_add",
        "ksm_client_remove",
    ],
    "_MspMixin": ["discover_msp", "apply_msp_plan"],
    "_MspTargetAdminBootstrapMixin": [
        "discover_target_admin_bootstrap_users",
        "discover_msp_target_admin_bootstrap",
        "apply_msp_target_admin_bootstrap_plan",
    ],
    "_EnterpriseMixin": [
        "apply_scim_plan",
        "apply_enterprise_plan",
        "discover_governance_transfer",
        "apply_governance_transfer_plan",
        "discover_scim_endpoints",
        "apply_device_approval_plan",
        "discover_device_approval",
    ],
    "_EnterpriseApiKeyMixin": [
        "discover_enterprise_api_keys",
        "apply_enterprise_api_key_plan",
    ],
    "_GatewayHaMixin": ["discover_gateway_ha", "prepare_gateway_ha_plan", "apply_gateway_ha_plan"],
    "_IntegrationsMixin": [
        "discover_events_configuration",
        "discover_identity_configuration",
        "apply_events_plan",
        "apply_identity_plan",
    ],
    "_EmailConfigMixin": [
        "discover_email_configs",
        "apply_email_config_plan",
    ],
    "_RotationMixin": [
        "apply_rotation_plan",
        "discover_pam_extended",
        "apply_pam_extended_plan",
        "discover_rotation_schedules",
        "discover_rotation_policies",
    ],
    "_SiemMixin": ["apply_siem_plan", "discover_siem_alerts"],
    "_WorkflowEpmMixin": [
        "discover_workflow_gates",
        "discover_workflows",
        "discover_privileged_access",
        "discover_epm_policies",
        "apply_workflow_plan",
        "apply_workflow_gate_plan",
        "apply_connection_profile_m_plan",
        "discover_connection_profile_m",
        "apply_saas_rotation_plan",
        "apply_secrets_sync_plan",
        "discover_epm_policy",
        "apply_epm_policy_plan",
        "discover_policy",
        "apply_policy_plan",
        "discover_jit",
        "discover_jit_access",
        "apply_jit_plan",
        "apply_jit_access_plan",
        "apply_privileged_access_plan",
        "discover_ai_agent",
        "apply_ai_agent_plan",
        "discover_nhi",
        "apply_nhi_plan",
        "discover_policies",
        "discover_saas_rotation",
        "discover_secrets_sync",
        "discover_ai_policy",
        "discover_ai_policy_configuration",
        "apply_ai_policy_plan",
        "discover_cloud_jit",
        "apply_cloud_jit_plan",
        "discover_itsm_gate",
        "apply_itsm_gate_plan",
        "discover_slack_gate",
        "apply_slack_gate_plan",
        "discover_db_access",
        "apply_db_access_plan",
        "discover_pipeline_env",
        "apply_pipeline_env_plan",
        "discover_mcp_binding",
        "apply_mcp_binding_plan",
        "discover_spiffe",
        "apply_spiffe_plan",
        "discover_ai_token",
        "discover_ai_token_configuration",
        "apply_ai_token_plan",
        "discover_pqc",
        "apply_pqc_plan",
        "discover_trust_chain",
        "apply_trust_chain_plan",
        "discover_cspm",
        "apply_cspm_plan",
        "discover_secret_scanner",
        "apply_secret_scanner_plan",
        "discover_agent_kit_m",
        "apply_agent_kit_m_plan",
        "discover_agentic_skill_policy",
        "apply_agentic_skill_policy_plan",
        "discover_agent_memory_policy",
        "apply_agent_memory_policy_plan",
        "discover_mcp_allowlist",
        "apply_mcp_allowlist_plan",
    ],
    "_KeeperDriveMixin": [
        "discover_keeper_drive_m",
        "apply_keeper_drive_m_plan",
        "discover_keeper_drive",
    ],
    "_TunnelMixin": [
        "discover_tunnel_m",
        "apply_tunnel_m_plan",
        "discover_tunnel_configs",
    ],
    "_AutomatorMixin": ["discover_automators", "apply_automator_plan"],
    "_ComplianceMixin": [
        "discover_compliance_m",
        "apply_compliance_m_plan",
        "discover_evidence_stream",
        "apply_evidence_stream_plan",
        "discover_cmmc",
        "apply_cmmc_plan",
        "discover_dora",
        "apply_dora_plan",
        "discover_ai_act",
        "apply_ai_act_plan",
    ],
}


EXPECTED_PROVIDER_METHOD_OWNERS = {
    "apply_plan": "_PamCoreMixin",
    "discover": "_PamCoreMixin",
    "unsupported_capabilities": "_PamCoreMixin",
    "check_tenant_bindings": "_PamCoreMixin",
    "apply_ksm_plan": "_KsmMixin",
    "discover_ksm_state": "_KsmMixin",
    "apply_msp_plan": "_MspMixin",
    "discover_msp": "_MspMixin",
    "apply_msp_target_admin_bootstrap_plan": "_MspTargetAdminBootstrapMixin",
    "discover_msp_target_admin_bootstrap": "_MspTargetAdminBootstrapMixin",
    "apply_enterprise_plan": "_EnterpriseMixin",
    "discover_enterprise": "_PamCoreMixin",
    "apply_enterprise_api_key_plan": "_EnterpriseApiKeyMixin",
    "discover_enterprise_api_keys": "_EnterpriseApiKeyMixin",
    "apply_gateway_ha_plan": "_GatewayHaMixin",
    "discover_gateway_ha": "_GatewayHaMixin",
    "prepare_gateway_ha_plan": "_GatewayHaMixin",
    "apply_events_plan": "_IntegrationsMixin",
    "apply_identity_plan": "_IntegrationsMixin",
    "apply_email_config_plan": "_EmailConfigMixin",
    "apply_rotation_plan": "_RotationMixin",
    "discover_rotation_policies": "_RotationMixin",
    "apply_siem_plan": "_SiemMixin",
    "discover_siem_alerts": "_SiemMixin",
    "discover_email_configs": "_EmailConfigMixin",
    "apply_workflow_plan": "_WorkflowEpmMixin",
    "discover_workflows": "_WorkflowEpmMixin",
    "apply_epm_policy_plan": "_WorkflowEpmMixin",
    "discover_epm_policies": "_WorkflowEpmMixin",
    "apply_jit_plan": "_WorkflowEpmMixin",
    "apply_jit_access_plan": "_WorkflowEpmMixin",
    "apply_privileged_access_plan": "_WorkflowEpmMixin",
    "discover_privileged_access": "_WorkflowEpmMixin",
    "apply_ai_agent_plan": "_WorkflowEpmMixin",
    "apply_nhi_plan": "_WorkflowEpmMixin",
    "apply_keeper_drive_m_plan": "_KeeperDriveMixin",
    "discover_keeper_drive": "_KeeperDriveMixin",
    "apply_tunnel_m_plan": "_TunnelMixin",
    "discover_tunnel_configs": "_TunnelMixin",
    "apply_automator_plan": "_AutomatorMixin",
    "discover_automators": "_AutomatorMixin",
    "apply_compliance_m_plan": "_ComplianceMixin",
    "discover_compliance_m": "_ComplianceMixin",
    "apply_cmmc_plan": "_ComplianceMixin",
    "apply_dora_plan": "_ComplianceMixin",
    "apply_evidence_stream_plan": "_ComplianceMixin",
}


def test_commander_provider_current_mixin_inheritance_order() -> None:
    assert [cls.__name__ for cls in CommanderCliProvider.__mro__[1:22]] == [
        "_TransportMixin",
        "_TransportExecMixin",
        "_ServiceModeTransportMixin",
        "_KsmMixin",
        "_PamCoreMixin",
        "_VaultMixin",
        "_SharingMixin",
        "_MspMixin",
        "_MspTargetAdminBootstrapMixin",
        "_EnterpriseMixin",
        "_AutomatorMixin",
        "_EnterpriseApiKeyMixin",
        "_GatewayHaMixin",
        "_IntegrationsMixin",
        "_EmailConfigMixin",
        "_RotationMixin",
        "_SiemMixin",
        "_WorkflowEpmMixin",
        "_KeeperDriveMixin",
        "_TunnelMixin",
        "_ComplianceMixin",
    ]


def test_mixin_public_dispatch_methods_match_current_surface() -> None:
    actual = {}
    for class_name in mixins.__all__:
        cls = getattr(mixins, class_name)
        actual[class_name] = [
            name
            for name, value in cls.__dict__.items()
            if inspect.isfunction(value) and not name.startswith("_")
        ]

    assert actual == EXPECTED_MIXIN_PUBLIC_METHODS


def test_commander_provider_dispatch_methods_resolve_to_current_mixin_owners() -> None:
    actual = {}
    for method_name in EXPECTED_PROVIDER_METHOD_OWNERS:
        actual[method_name] = next(
            cls.__name__ for cls in CommanderCliProvider.__mro__ if method_name in cls.__dict__
        )

    assert actual == EXPECTED_PROVIDER_METHOD_OWNERS
