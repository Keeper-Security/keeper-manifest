"""Dispatch tables for CLI plan/apply routing."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from keeper_manifest.core import compute_identity_diff, compute_siem_diff
from keeper_manifest.core.agent_kit_diff import compute_agent_kit_diff
from keeper_manifest.core.agent_memory_policy_diff import compute_agent_memory_policy_diff
from keeper_manifest.core.agentic_skill_policy_diff import compute_agentic_skill_policy_diff
from keeper_manifest.core.ai_act_diff import compute_ai_act_diff
from keeper_manifest.core.ai_agent_diff import compute_ai_agent_diff
from keeper_manifest.core.ai_policy_diff import compute_ai_policy_diff
from keeper_manifest.core.ai_token_diff import compute_ai_token_diff
from keeper_manifest.core.automator_diff import compute_automator_diff
from keeper_manifest.core.capabilities import FAMILY_DESCRIPTORS, FamilyDescriptor
from keeper_manifest.core.cloud_jit_diff import compute_cloud_jit_diff
from keeper_manifest.core.cmmc_diff import compute_cmmc_diff
from keeper_manifest.core.compliance_diff import compute_compliance_diff
from keeper_manifest.core.connection_profile_diff import compute_connection_profile_diff
from keeper_manifest.core.cspm_diff import compute_cspm_diff
from keeper_manifest.core.db_access_diff import compute_db_access_diff
from keeper_manifest.core.device_approval_diff import compute_device_approval_diff
from keeper_manifest.core.dora_diff import compute_dora_diff
from keeper_manifest.core.email_diff import compute_email_diff
from keeper_manifest.core.enterprise_api_key_diff import compute_enterprise_api_key_diff
from keeper_manifest.core.enterprise_diff import compute_enterprise_diff
from keeper_manifest.core.epm_diff import compute_epm_policy_diff
from keeper_manifest.core.evidence_stream_diff import compute_evidence_stream_diff
from keeper_manifest.core.gateway_ha_diff import compute_gateway_ha_diff
from keeper_manifest.core.integrations_events_diff import compute_events_diff
from keeper_manifest.core.itsm_gate_diff import compute_itsm_gate_diff
from keeper_manifest.core.keeper_drive_diff import compute_keeper_drive_diff
from keeper_manifest.core.ksm_diff import compute_ksm_diff
from keeper_manifest.core.mcp_allowlist_diff import compute_mcp_allowlist_diff
from keeper_manifest.core.mcp_diff import compute_mcp_diff
from keeper_manifest.core.models_policy import compute_policy_diff
from keeper_manifest.core.nhi_diff import compute_nhi_diff
from keeper_manifest.core.pipeline_env_diff import compute_pipeline_env_diff
from keeper_manifest.core.pqc_diff import compute_pqc_diff
from keeper_manifest.core.privileged_access_diff import compute_privileged_access_diff
from keeper_manifest.core.saas_rotation_diff import compute_saas_rotation_diff
from keeper_manifest.core.scim_diff import compute_scim_diff
from keeper_manifest.core.secret_scanner_diff import compute_secret_scanner_diff
from keeper_manifest.core.secrets_sync_diff import compute_secrets_sync_diff
from keeper_manifest.core.slack_gate_diff import compute_slack_gate_diff
from keeper_manifest.core.spiffe_diff import compute_spiffe_diff
from keeper_manifest.core.trust_chain_diff import compute_trust_chain_diff
from keeper_manifest.core.tunnel_diff import compute_tunnel_diff
from keeper_manifest.core.workflow_diff import compute_workflow_diff
from keeper_manifest.core.workflow_gate_diff import compute_workflow_gate_diff

try:
    from keeper_manifest.core.pam_extended_diff import (
        compute_pam_extended_diff,  # stripped in public build
    )
except ImportError:
    compute_pam_extended_diff = None  # type: ignore[assignment]


_PLAN_DISPATCH_ORDER: tuple[str, ...] = (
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
    "device_approval",
    "automator",
    "keeper_drive_m",
    "agent_kit_m",
)

_PLAN_DISPATCH: dict[str, Any] = {
    "identity": compute_identity_diff,
    "ksm": compute_ksm_diff,
    "events": compute_events_diff,
    "pam_extended": compute_pam_extended_diff,
    "epm_policy": compute_epm_policy_diff,
    "policy": compute_policy_diff,
    "siem": compute_siem_diff,
    "scim": compute_scim_diff,
    "enterprise": compute_enterprise_diff,
    "enterprise_api_key": compute_enterprise_api_key_diff,
    "nhi": compute_nhi_diff,
    "ai_agent": compute_ai_agent_diff,
    "agentic_skill_policy": compute_agentic_skill_policy_diff,
    "agent_memory_policy": compute_agent_memory_policy_diff,
    "mcp_allowlist": compute_mcp_allowlist_diff,
    "privileged_access": compute_privileged_access_diff,
    "workflow": compute_workflow_diff,
    "saas_rotation": compute_saas_rotation_diff,
    "secrets_sync": compute_secrets_sync_diff,
    "email": compute_email_diff,
    "ai_act": compute_ai_act_diff,
    "ai_policy": compute_ai_policy_diff,
    "ai_token": compute_ai_token_diff,
    "cmmc": compute_cmmc_diff,
    "dora": compute_dora_diff,
    "pqc": compute_pqc_diff,
    "itsm_gate": compute_itsm_gate_diff,
    "slack_gate": compute_slack_gate_diff,
    "mcp_binding": compute_mcp_diff,
    "spiffe": compute_spiffe_diff,
    "workflow_gate": compute_workflow_gate_diff,
    "trust_chain": compute_trust_chain_diff,
    "connection_profile_m": compute_connection_profile_diff,
    "db_access": compute_db_access_diff,
    "gateway_ha": compute_gateway_ha_diff,
    "tunnel_m": compute_tunnel_diff,
    "pipeline_env": compute_pipeline_env_diff,
    "cloud_jit": compute_cloud_jit_diff,
    "compliance_m": compute_compliance_diff,
    "cspm": compute_cspm_diff,
    "device_approval": compute_device_approval_diff,
    "automator": compute_automator_diff,
    "evidence_stream": compute_evidence_stream_diff,
    "secret_scanner": compute_secret_scanner_diff,
    "keeper_drive_m": compute_keeper_drive_diff,
    "agent_kit_m": compute_agent_kit_diff,
}

_APPLY_DISPATCH_ORDER: tuple[str, ...] = (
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
    "device_approval",
    "automator",
    "keeper_drive_m",
    "agent_kit_m",
    "k8s_eso",
    "terraform",
)

_APPLY_DISPATCH: dict[str, str] = {
    "msp": "apply_msp_plan",
    "identity": "apply_identity_plan",
    "jit": "apply_jit_access_plan",
    "rotation": "apply_rotation_plan",
    "ksm": "apply_ksm_plan",
    "scim": "apply_scim_plan",
    "enterprise": "apply_enterprise_plan",
    "enterprise_api_key": "apply_enterprise_api_key_plan",
    "admin_bootstrap": "apply_msp_target_admin_bootstrap_plan",
    "pam_extended": "apply_pam_extended_plan",
    "epm": "apply_epm_policy_plan",
    "nhi": "apply_nhi_plan",
    "ai_agent": "apply_ai_agent_plan",
    "agentic_skill_policy": "apply_agentic_skill_policy_plan",
    "agent_memory_policy": "apply_agent_memory_policy_plan",
    "mcp_allowlist": "apply_mcp_allowlist_plan",
    "privileged_access": "apply_privileged_access_plan",
    "workflow": "apply_workflow_plan",
    "saas_rotation": "apply_saas_rotation_plan",
    "secrets_sync": "apply_secrets_sync_plan",
    "email": "apply_email_config_plan",
    "events": "apply_events_plan",
    "siem": "apply_siem_plan",
    "epm_policy": "apply_epm_policy_plan",
    "policy": "apply_policy_plan",
    "ai_act": "apply_ai_act_plan",
    "ai_policy": "apply_ai_policy_plan",
    "ai_token": "apply_ai_token_plan",  # nosec B105
    "cmmc": "apply_cmmc_plan",
    "dora": "apply_dora_plan",
    "pqc": "apply_pqc_plan",
    "itsm_gate": "apply_itsm_gate_plan",
    "slack_gate": "apply_slack_gate_plan",
    "mcp_binding": "apply_mcp_binding_plan",
    "spiffe": "apply_spiffe_plan",
    "workflow_gate": "apply_workflow_gate_plan",
    "trust_chain": "apply_trust_chain_plan",
    "connection_profile_m": "apply_connection_profile_m_plan",
    "db_access": "apply_db_access_plan",
    "gateway_ha": "apply_gateway_ha_plan",
    "tunnel_m": "apply_tunnel_m_plan",
    "pipeline_env": "apply_pipeline_env_plan",
    "cloud_jit": "apply_cloud_jit_plan",
    "compliance_m": "apply_compliance_m_plan",
    "cspm": "apply_cspm_plan",
    "evidence_stream": "apply_evidence_stream_plan",
    "secret_scanner": "apply_secret_scanner_plan",  # nosec B105
    "device_approval": "apply_device_approval_plan",
    "automator": "apply_automator_plan",
    "keeper_drive_m": "apply_keeper_drive_m_plan",
    "agent_kit_m": "apply_agent_kit_m_plan",
}


@dataclass(frozen=True)
class DispatchRegistry:
    """Plan/apply dispatch metadata used by CLI runners."""

    plan_order: tuple[str, ...] = _PLAN_DISPATCH_ORDER
    plan_dispatch: dict[str, Any] = field(default_factory=lambda: _PLAN_DISPATCH)
    apply_order: tuple[str, ...] = _APPLY_DISPATCH_ORDER
    apply_dispatch: dict[str, str] = field(default_factory=lambda: _APPLY_DISPATCH)


plan_dispatch = _PLAN_DISPATCH
apply_dispatch = _APPLY_DISPATCH
FAMILY_REGISTRY: dict[str, FamilyDescriptor] = dict(FAMILY_DESCRIPTORS)
