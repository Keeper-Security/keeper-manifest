# Domains migration inventory (MNT-309)

Inventory only - no file moves. Human sign-off required before migration.

## Legacy `core/models_*.py` and `core/*_diff.py`

| Legacy path | `core/domains/...` target (if any) | Notes | module-string grep hits |
|---|---|---|---:|
| `keeper_manifest/core/agent_kit_diff.py` | `keeper_manifest/core/domains/ai/agent_kit_diff.py` | shim → domains | 2 |
| `keeper_manifest/core/agent_memory_policy_diff.py` | `keeper_manifest/core/domains/ai/agent_memory_policy_diff.py` | shim → domains | 2 |
| `keeper_manifest/core/agentic_skill_policy_diff.py` | `keeper_manifest/core/domains/ai/agentic_skill_policy_diff.py` | shim → domains | 2 |
| `keeper_manifest/core/ai_act_diff.py` | `keeper_manifest/core/domains/ai/ai_act_diff.py` | shim → domains | 2 |
| `keeper_manifest/core/ai_agent_diff.py` | `keeper_manifest/core/domains/ai/ai_agent_diff.py` | shim → domains | 2 |
| `keeper_manifest/core/ai_policy_diff.py` | `keeper_manifest/core/domains/ai/ai_policy_diff.py` | shim → domains | 3 |
| `keeper_manifest/core/ai_token_diff.py` | `keeper_manifest/core/domains/ai/ai_token_diff.py` | shim → domains | 3 |
| `keeper_manifest/core/automator_diff.py` | `keeper_manifest/core/domains/automation/automator_diff.py` | shim → domains | 1 |
| `keeper_manifest/core/cloud_jit_diff.py` | `keeper_manifest/core/domains/jit/cloud_jit_diff.py` | shim → domains | 2 |
| `keeper_manifest/core/cmmc_diff.py` | `keeper_manifest/core/domains/compliance/cmmc_diff.py` | shim → domains | 2 |
| `keeper_manifest/core/compliance_diff.py` | `keeper_manifest/core/domains/compliance/compliance_diff.py` | shim → domains | 2 |
| `keeper_manifest/core/connection_profile_diff.py` | `keeper_manifest/core/domains/pam/connection_profile_diff.py` | shim → domains | 2 |
| `keeper_manifest/core/cspm_diff.py` | `keeper_manifest/core/domains/compliance/cspm_diff.py` | shim → domains | 2 |
| `keeper_manifest/core/db_access_diff.py` | `keeper_manifest/core/domains/pam/db_access_diff.py` | shim → domains | 2 |
| `keeper_manifest/core/device_approval_diff.py` | `keeper_manifest/core/domains/enterprise/device_approval_diff.py` | shim → domains | 1 |
| `keeper_manifest/core/diff.py` | - | legacy at core root | 128 |
| `keeper_manifest/core/diff_helpers.py` | - | legacy at core root | 18 |
| `keeper_manifest/core/dora_diff.py` | `keeper_manifest/core/domains/compliance/dora_diff.py` | shim → domains | 2 |
| `keeper_manifest/core/email_diff.py` | `keeper_manifest/core/domains/integrations/email_diff.py` | shim → domains | 2 |
| `keeper_manifest/core/enterprise_api_key_diff.py` | `keeper_manifest/core/domains/enterprise/enterprise_api_key_diff.py` | shim → domains | 2 |
| `keeper_manifest/core/enterprise_diff.py` | `keeper_manifest/core/domains/enterprise/enterprise_diff.py` | shim → domains | 3 |
| `keeper_manifest/core/epm_diff.py` | `keeper_manifest/core/domains/pam/epm_diff.py` | shim → domains | 3 |
| `keeper_manifest/core/evidence_stream_diff.py` | `keeper_manifest/core/domains/compliance/evidence_stream_diff.py` | shim → domains | 2 |
| `keeper_manifest/core/gateway_ha_diff.py` | `keeper_manifest/core/domains/pam/gateway_ha_diff.py` | shim → domains | 2 |
| `keeper_manifest/core/integrations_events_diff.py` | `keeper_manifest/core/domains/integrations/integrations_events_diff.py` | shim → domains | 3 |
| `keeper_manifest/core/integrations_identity_diff.py` | `keeper_manifest/core/domains/integrations/integrations_identity_diff.py` | shim → domains | 2 |
| `keeper_manifest/core/itsm_gate_diff.py` | `keeper_manifest/core/domains/integrations/itsm_gate_diff.py` | shim → domains | 2 |
| `keeper_manifest/core/jit_access_diff.py` | `keeper_manifest/core/domains/jit/jit_access_diff.py` | shim → domains | 0 |
| `keeper_manifest/core/keeper_drive_diff.py` | `keeper_manifest/core/domains/vault/keeper_drive_diff.py` | shim → domains | 2 |
| `keeper_manifest/core/ksm_diff.py` | `keeper_manifest/core/domains/ksm/ksm_diff.py` | shim → domains | 2 |
| `keeper_manifest/core/mcp_allowlist_diff.py` | `keeper_manifest/core/domains/integrations/mcp_allowlist_diff.py` | shim → domains | 2 |
| `keeper_manifest/core/mcp_diff.py` | - | legacy at core root | 2 |
| `keeper_manifest/core/models_agent_kit.py` | `keeper_manifest/core/domains/ai/models_agent_kit.py` | shim → domains | 3 |
| `keeper_manifest/core/models_agent_memory_policy.py` | `keeper_manifest/core/domains/ai/models_agent_memory_policy.py` | shim → domains | 3 |
| `keeper_manifest/core/models_agentic_skill_policy.py` | `keeper_manifest/core/domains/ai/models_agentic_skill_policy.py` | shim → domains | 3 |
| `keeper_manifest/core/models_ai_act.py` | `keeper_manifest/core/domains/ai/models_ai_act.py` | shim → domains | 3 |
| `keeper_manifest/core/models_ai_agent.py` | `keeper_manifest/core/domains/ai/models_ai_agent.py` | shim → domains | 5 |
| `keeper_manifest/core/models_ai_policy.py` | `keeper_manifest/core/domains/ai/models_ai_policy.py` | shim → domains | 4 |
| `keeper_manifest/core/models_ai_token.py` | `keeper_manifest/core/domains/ai/models_ai_token.py` | shim → domains | 6 |
| `keeper_manifest/core/models_apply_envelope.py` | - | legacy at core root | 5 |
| `keeper_manifest/core/models_automator.py` | `keeper_manifest/core/domains/automation/models_automator.py` | shim → domains | 3 |
| `keeper_manifest/core/models_cloud_jit.py` | `keeper_manifest/core/domains/jit/models_cloud_jit.py` | shim → domains | 3 |
| `keeper_manifest/core/models_cmmc.py` | `keeper_manifest/core/domains/compliance/models_cmmc.py` | shim → domains | 3 |
| `keeper_manifest/core/models_compliance.py` | `keeper_manifest/core/domains/compliance/models_compliance.py` | shim → domains | 3 |
| `keeper_manifest/core/models_connection_profile.py` | `keeper_manifest/core/domains/pam/models_connection_profile.py` | shim → domains | 3 |
| `keeper_manifest/core/models_cspm.py` | `keeper_manifest/core/domains/compliance/models_cspm.py` | shim → domains | 3 |
| `keeper_manifest/core/models_db_access.py` | `keeper_manifest/core/domains/pam/models_db_access.py` | shim → domains | 3 |
| `keeper_manifest/core/models_device_approval.py` | `keeper_manifest/core/domains/enterprise/models_device_approval.py` | shim → domains | 3 |
| `keeper_manifest/core/models_dora.py` | `keeper_manifest/core/domains/compliance/models_dora.py` | shim → domains | 3 |
| `keeper_manifest/core/models_email.py` | `keeper_manifest/core/domains/integrations/models_email.py` | shim → domains | 3 |
| `keeper_manifest/core/models_enterprise.py` | `keeper_manifest/core/domains/enterprise/models_enterprise.py` | shim → domains | 10 |
| `keeper_manifest/core/models_enterprise_api_key.py` | `keeper_manifest/core/domains/enterprise/models_enterprise_api_key.py` | shim → domains | 6 |
| `keeper_manifest/core/models_epm.py` | `keeper_manifest/core/domains/pam/models_epm.py` | shim → domains | 3 |
| `keeper_manifest/core/models_evidence_stream.py` | `keeper_manifest/core/domains/compliance/models_evidence_stream.py` | shim → domains | 3 |
| `keeper_manifest/core/models_gateway_ha.py` | `keeper_manifest/core/domains/pam/models_gateway_ha.py` | shim → domains | 3 |
| `keeper_manifest/core/models_integrations_events.py` | `keeper_manifest/core/domains/integrations/models_integrations_events.py` | shim → domains | 4 |
| `keeper_manifest/core/models_integrations_identity.py` | `keeper_manifest/core/domains/integrations/models_integrations_identity.py` | shim → domains | 3 |
| `keeper_manifest/core/models_itsm_gate.py` | `keeper_manifest/core/domains/integrations/models_itsm_gate.py` | shim → domains | 3 |
| `keeper_manifest/core/models_jit.py` | `keeper_manifest/core/domains/jit/models_jit.py` | shim → domains | 4 |
| `keeper_manifest/core/models_k8s_eso.py` | - | legacy at core root | 4 |
| `keeper_manifest/core/models_keeper_drive.py` | `keeper_manifest/core/domains/vault/models_keeper_drive.py` | shim → domains | 5 |
| `keeper_manifest/core/models_keeper_manifest_spec.py` | `keeper_manifest/core/domains/spec/models_keeper_manifest_spec.py` | shim → domains | 6 |
| `keeper_manifest/core/models_ksm.py` | `keeper_manifest/core/domains/ksm/models_ksm.py` | shim → domains | 7 |
| `keeper_manifest/core/models_mcp.py` | `keeper_manifest/core/domains/integrations/models_mcp.py` | shim → domains | 4 |
| `keeper_manifest/core/models_mcp_allowlist.py` | `keeper_manifest/core/domains/integrations/models_mcp_allowlist.py` | shim → domains | 3 |
| `keeper_manifest/core/models_msp.py` | `keeper_manifest/core/domains/msp/models_msp.py` | shim → domains | 8 |
| `keeper_manifest/core/models_msp_target_admin_bootstrap.py` | `keeper_manifest/core/domains/msp/models_msp_target_admin_bootstrap.py` | shim → domains | 7 |
| `keeper_manifest/core/models_nhi.py` | `keeper_manifest/core/domains/ai/models_nhi.py` | shim → domains | 6 |
| `keeper_manifest/core/models_pam_extended.py` | `keeper_manifest/core/domains/pam/models_pam_extended.py` | shim → domains | 4 |
| `keeper_manifest/core/models_pipeline_env.py` | `keeper_manifest/core/domains/pam/models_pipeline_env.py` | shim → domains | 3 |
| `keeper_manifest/core/models_policy.py` | `keeper_manifest/core/domains/policy/models_policy.py` | shim → domains | 8 |
| `keeper_manifest/core/models_pqc.py` | `keeper_manifest/core/domains/compliance/models_pqc.py` | shim → domains | 4 |
| `keeper_manifest/core/models_privileged_access.py` | `keeper_manifest/core/domains/pam/models_privileged_access.py` | shim → domains | 4 |
| `keeper_manifest/core/models_rotation.py` | `keeper_manifest/core/domains/pam/models_rotation.py` | shim → domains | 4 |
| `keeper_manifest/core/models_saas_rotation.py` | `keeper_manifest/core/domains/pam/models_saas_rotation.py` | shim → domains | 4 |
| `keeper_manifest/core/models_scim.py` | `keeper_manifest/core/domains/enterprise/models_scim.py` | shim → domains | 3 |
| `keeper_manifest/core/models_secret_scanner.py` | `keeper_manifest/core/domains/pam/models_secret_scanner.py` | shim → domains | 3 |
| `keeper_manifest/core/models_secrets_sync.py` | `keeper_manifest/core/domains/pam/models_secrets_sync.py` | shim → domains | 4 |
| `keeper_manifest/core/models_siem.py` | `keeper_manifest/core/domains/integrations/models_siem.py` | shim → domains | 5 |
| `keeper_manifest/core/models_slack_gate.py` | `keeper_manifest/core/domains/integrations/models_slack_gate.py` | shim → domains | 3 |
| `keeper_manifest/core/models_spiffe.py` | `keeper_manifest/core/domains/spiffe/models_spiffe.py` | shim → domains | 5 |
| `keeper_manifest/core/models_terraform.py` | - | legacy at core root | 5 |
| `keeper_manifest/core/models_trust_chain.py` | `keeper_manifest/core/domains/compliance/models_trust_chain.py` | shim → domains | 3 |
| `keeper_manifest/core/models_tunnel.py` | `keeper_manifest/core/domains/pam/models_tunnel.py` | shim → domains | 4 |
| `keeper_manifest/core/models_vault_sharing.py` | `keeper_manifest/core/domains/vault/models_vault_sharing.py` | shim → domains | 2 |
| `keeper_manifest/core/models_workflow.py` | `keeper_manifest/core/domains/workflow/models_workflow.py` | shim → domains | 6 |
| `keeper_manifest/core/models_workflow_gate.py` | `keeper_manifest/core/domains/workflow/models_workflow_gate.py` | shim → domains | 3 |
| `keeper_manifest/core/msp_diff.py` | `keeper_manifest/core/domains/msp/msp_diff.py` | shim → domains | 1 |
| `keeper_manifest/core/msp_target_admin_bootstrap_diff.py` | `keeper_manifest/core/domains/msp/msp_target_admin_bootstrap_diff.py` | shim → domains | 3 |
| `keeper_manifest/core/nhi_diff.py` | `keeper_manifest/core/domains/ai/nhi_diff.py` | shim → domains | 2 |
| `keeper_manifest/core/pam_extended_diff.py` | `keeper_manifest/core/domains/pam/pam_extended_diff.py` | shim → domains | 3 |
| `keeper_manifest/core/pipeline_env_diff.py` | `keeper_manifest/core/domains/pam/pipeline_env_diff.py` | shim → domains | 2 |
| `keeper_manifest/core/pqc_diff.py` | `keeper_manifest/core/domains/compliance/pqc_diff.py` | shim → domains | 2 |
| `keeper_manifest/core/privileged_access_diff.py` | `keeper_manifest/core/domains/pam/privileged_access_diff.py` | shim → domains | 2 |
| `keeper_manifest/core/saas_rotation_diff.py` | `keeper_manifest/core/domains/pam/saas_rotation_diff.py` | shim → domains | 2 |
| `keeper_manifest/core/scim_diff.py` | `keeper_manifest/core/domains/enterprise/scim_diff.py` | shim → domains | 3 |
| `keeper_manifest/core/secret_scanner_diff.py` | `keeper_manifest/core/domains/pam/secret_scanner_diff.py` | shim → domains | 2 |
| `keeper_manifest/core/secrets_sync_diff.py` | `keeper_manifest/core/domains/pam/secrets_sync_diff.py` | shim → domains | 1 |
| `keeper_manifest/core/sharing_diff.py` | `keeper_manifest/core/domains/vault/sharing_diff.py` | shim → domains | 3 |
| `keeper_manifest/core/siem_diff.py` | `keeper_manifest/core/domains/integrations/siem_diff.py` | shim → domains | 2 |
| `keeper_manifest/core/slack_gate_diff.py` | `keeper_manifest/core/domains/integrations/slack_gate_diff.py` | shim → domains | 2 |
| `keeper_manifest/core/spiffe_diff.py` | `keeper_manifest/core/domains/spiffe/spiffe_diff.py` | shim → domains | 2 |
| `keeper_manifest/core/trust_chain_diff.py` | `keeper_manifest/core/domains/compliance/trust_chain_diff.py` | shim → domains | 2 |
| `keeper_manifest/core/tunnel_diff.py` | `keeper_manifest/core/domains/pam/tunnel_diff.py` | shim → domains | 2 |
| `keeper_manifest/core/vault_diff.py` | `keeper_manifest/core/domains/vault/vault_diff.py` | shim → domains | 2 |
| `keeper_manifest/core/workflow_diff.py` | `keeper_manifest/core/domains/workflow/workflow_diff.py` | shim → domains | 2 |
| `keeper_manifest/core/workflow_gate_diff.py` | `keeper_manifest/core/domains/workflow/workflow_gate_diff.py` | shim → domains | 3 |

## Domain tree coverage

- `core/domains/**/models_*.py`: **52** files
- `core/domains/**/*_diff.py`: **49** files

## Confirmed shims (legacy path re-exports domains)

| Shim (core root) | Re-export target (from file header) |
|---|---|
| `keeper_manifest/core/models_agent_kit.py` | `keeper_manifest.core.domains.ai.models_agent_kit` |
| `keeper_manifest/core/models_agent_memory_policy.py` | `keeper_manifest.core.domains.ai.models_agent_memory_policy` |
| `keeper_manifest/core/models_agentic_skill_policy.py` | `keeper_manifest.core.domains.ai.models_agentic_skill_policy` |
| `keeper_manifest/core/models_ai_act.py` | `keeper_manifest.core.domains.ai.models_ai_act` |
| `keeper_manifest/core/models_ai_agent.py` | `keeper_manifest.core.domains.ai.models_ai_agent` |
| `keeper_manifest/core/models_ai_policy.py` | `keeper_manifest.core.domains.ai.models_ai_policy` |
| `keeper_manifest/core/models_ai_token.py` | `keeper_manifest.core.domains.ai.models_ai_token` |
| `keeper_manifest/core/models_automator.py` | `keeper_manifest.core.domains.automation.models_automator` |
| `keeper_manifest/core/models_cloud_jit.py` | `keeper_manifest.core.domains.jit.models_cloud_jit` |
| `keeper_manifest/core/models_cmmc.py` | `keeper_manifest.core.domains.compliance.models_cmmc` |
| `keeper_manifest/core/models_compliance.py` | `keeper_manifest.core.domains.compliance.models_compliance` |
| `keeper_manifest/core/models_connection_profile.py` | `keeper_manifest.core.domains.pam.models_connection_profile` |
| `keeper_manifest/core/models_cspm.py` | `keeper_manifest.core.domains.compliance.models_cspm` |
| `keeper_manifest/core/models_db_access.py` | `keeper_manifest.core.domains.pam.models_db_access` |
| `keeper_manifest/core/models_device_approval.py` | `keeper_manifest.core.domains.enterprise.models_device_approval` |
| `keeper_manifest/core/models_dora.py` | `keeper_manifest.core.domains.compliance.models_dora` |
| `keeper_manifest/core/models_email.py` | `keeper_manifest.core.domains.integrations.models_email` |
| `keeper_manifest/core/models_enterprise.py` | `keeper_manifest.core.domains.enterprise.models_enterprise` |
| `keeper_manifest/core/models_enterprise_api_key.py` | `keeper_manifest.core.domains.enterprise.models_enterprise_api_key` |
| `keeper_manifest/core/models_epm.py` | `keeper_manifest.core.domains.pam.models_epm` |
| `keeper_manifest/core/models_evidence_stream.py` | `keeper_manifest.core.domains.compliance.models_evidence_stream` |
| `keeper_manifest/core/models_gateway_ha.py` | `keeper_manifest.core.domains.pam.models_gateway_ha` |
| `keeper_manifest/core/models_integrations_events.py` | `keeper_manifest.core.domains.integrations.models_integrations_events` |
| `keeper_manifest/core/models_integrations_identity.py` | `keeper_manifest.core.domains.integrations.models_integrations_identity` |
| `keeper_manifest/core/models_itsm_gate.py` | `keeper_manifest.core.domains.integrations.models_itsm_gate` |
| `keeper_manifest/core/models_jit.py` | `keeper_manifest.core.domains.jit.models_jit` |
| `keeper_manifest/core/models_keeper_drive.py` | `keeper_manifest.core.domains.vault.models_keeper_drive` |
| `keeper_manifest/core/models_keeper_manifest_spec.py` | `keeper_manifest.core.domains.spec.models_keeper_manifest_spec` |
| `keeper_manifest/core/models_ksm.py` | `keeper_manifest.core.domains.ksm.models_ksm` |
| `keeper_manifest/core/models_mcp.py` | `keeper_manifest.core.domains.integrations.models_mcp` |
| `keeper_manifest/core/models_mcp_allowlist.py` | `keeper_manifest.core.domains.integrations.models_mcp_allowlist` |
| `keeper_manifest/core/models_msp.py` | `keeper_manifest.core.domains.msp.models_msp` |
| `keeper_manifest/core/models_msp_target_admin_bootstrap.py` | `keeper_manifest.core.domains.msp.models_msp_target_admin_bootstrap` |
| `keeper_manifest/core/models_nhi.py` | `keeper_manifest.core.domains.ai.models_nhi` |
| `keeper_manifest/core/models_pam_extended.py` | `keeper_manifest.core.domains.pam.models_pam_extended` |
| `keeper_manifest/core/models_pipeline_env.py` | `keeper_manifest.core.domains.pam.models_pipeline_env` |
| `keeper_manifest/core/models_policy.py` | `keeper_manifest.core.domains.policy.models_policy` |
| `keeper_manifest/core/models_pqc.py` | `keeper_manifest.core.domains.compliance.models_pqc` |
| `keeper_manifest/core/models_privileged_access.py` | `keeper_manifest.core.domains.pam.models_privileged_access` |
| `keeper_manifest/core/models_rotation.py` | `keeper_manifest.core.domains.pam.models_rotation` |
| `keeper_manifest/core/models_saas_rotation.py` | `keeper_manifest.core.domains.pam.models_saas_rotation` |
| `keeper_manifest/core/models_scim.py` | `keeper_manifest.core.domains.enterprise.models_scim` |
| `keeper_manifest/core/models_secret_scanner.py` | `keeper_manifest.core.domains.pam.models_secret_scanner` |
| `keeper_manifest/core/models_secrets_sync.py` | `keeper_manifest.core.domains.pam.models_secrets_sync` |
| `keeper_manifest/core/models_siem.py` | `keeper_manifest.core.domains.integrations.models_siem` |
| `keeper_manifest/core/models_slack_gate.py` | `keeper_manifest.core.domains.integrations.models_slack_gate` |
| `keeper_manifest/core/models_spiffe.py` | `keeper_manifest.core.domains.spiffe.models_spiffe` |
| `keeper_manifest/core/models_trust_chain.py` | `keeper_manifest.core.domains.compliance.models_trust_chain` |
| `keeper_manifest/core/models_tunnel.py` | `keeper_manifest.core.domains.pam.models_tunnel` |
| `keeper_manifest/core/models_vault_sharing.py` | `keeper_manifest.core.domains.vault.models_vault_sharing` |
| `keeper_manifest/core/models_workflow.py` | `keeper_manifest.core.domains.workflow.models_workflow` |
| `keeper_manifest/core/models_workflow_gate.py` | `keeper_manifest.core.domains.workflow.models_workflow_gate` |
| `keeper_manifest/core/agent_kit_diff.py` | `keeper_manifest.core.domains.ai.agent_kit_diff` |
| `keeper_manifest/core/agent_memory_policy_diff.py` | `keeper_manifest.core.domains.ai.agent_memory_policy_diff` |
| `keeper_manifest/core/agentic_skill_policy_diff.py` | `keeper_manifest.core.domains.ai.agentic_skill_policy_diff` |
| `keeper_manifest/core/ai_act_diff.py` | `keeper_manifest.core.domains.ai.ai_act_diff` |
| `keeper_manifest/core/ai_agent_diff.py` | `keeper_manifest.core.domains.ai.ai_agent_diff` |
| `keeper_manifest/core/ai_policy_diff.py` | `keeper_manifest.core.domains.ai.ai_policy_diff` |
| `keeper_manifest/core/ai_token_diff.py` | `keeper_manifest.core.domains.ai.ai_token_diff` |
| `keeper_manifest/core/automator_diff.py` | `keeper_manifest.core.domains.automation.automator_diff` |
| `keeper_manifest/core/cloud_jit_diff.py` | `keeper_manifest.core.domains.jit.cloud_jit_diff` |
| `keeper_manifest/core/cmmc_diff.py` | `keeper_manifest.core.domains.compliance.cmmc_diff` |
| `keeper_manifest/core/compliance_diff.py` | `keeper_manifest.core.domains.compliance.compliance_diff` |
| `keeper_manifest/core/connection_profile_diff.py` | `keeper_manifest.core.domains.pam.connection_profile_diff` |
| `keeper_manifest/core/cspm_diff.py` | `keeper_manifest.core.domains.compliance.cspm_diff` |
| `keeper_manifest/core/db_access_diff.py` | `keeper_manifest.core.domains.pam.db_access_diff` |
| `keeper_manifest/core/device_approval_diff.py` | `keeper_manifest.core.domains.enterprise.device_approval_diff` |
| `keeper_manifest/core/dora_diff.py` | `keeper_manifest.core.domains.compliance.dora_diff` |
| `keeper_manifest/core/email_diff.py` | `keeper_manifest.core.domains.integrations.email_diff` |
| `keeper_manifest/core/enterprise_api_key_diff.py` | `keeper_manifest.core.domains.enterprise.enterprise_api_key_diff` |
| `keeper_manifest/core/enterprise_diff.py` | `keeper_manifest.core.domains.enterprise.enterprise_diff` |
| `keeper_manifest/core/epm_diff.py` | `keeper_manifest.core.domains.pam.epm_diff` |
| `keeper_manifest/core/evidence_stream_diff.py` | `keeper_manifest.core.domains.compliance.evidence_stream_diff` |
| `keeper_manifest/core/gateway_ha_diff.py` | `keeper_manifest.core.domains.pam.gateway_ha_diff` |
| `keeper_manifest/core/integrations_events_diff.py` | `keeper_manifest.core.domains.integrations.integrations_events_diff` |
| `keeper_manifest/core/integrations_identity_diff.py` | `keeper_manifest.core.domains.integrations.integrations_identity_diff` |
| `keeper_manifest/core/itsm_gate_diff.py` | `keeper_manifest.core.domains.integrations.itsm_gate_diff` |
| `keeper_manifest/core/jit_access_diff.py` | `keeper_manifest.core.domains.jit.jit_access_diff` |
| `keeper_manifest/core/keeper_drive_diff.py` | `keeper_manifest.core.domains.vault.keeper_drive_diff` |
| `keeper_manifest/core/ksm_diff.py` | `keeper_manifest.core.domains.ksm.ksm_diff` |
| `keeper_manifest/core/mcp_allowlist_diff.py` | `keeper_manifest.core.domains.integrations.mcp_allowlist_diff` |
| `keeper_manifest/core/msp_diff.py` | `keeper_manifest.core.domains.msp.msp_diff` |
| `keeper_manifest/core/msp_target_admin_bootstrap_diff.py` | `keeper_manifest.core.domains.msp.msp_target_admin_bootstrap_diff` |
| `keeper_manifest/core/nhi_diff.py` | `keeper_manifest.core.domains.ai.nhi_diff` |
| `keeper_manifest/core/pam_extended_diff.py` | `keeper_manifest.core.domains.pam.pam_extended_diff` |
| `keeper_manifest/core/pipeline_env_diff.py` | `keeper_manifest.core.domains.pam.pipeline_env_diff` |
| `keeper_manifest/core/pqc_diff.py` | `keeper_manifest.core.domains.compliance.pqc_diff` |
| `keeper_manifest/core/privileged_access_diff.py` | `keeper_manifest.core.domains.pam.privileged_access_diff` |
| `keeper_manifest/core/saas_rotation_diff.py` | `keeper_manifest.core.domains.pam.saas_rotation_diff` |
| `keeper_manifest/core/scim_diff.py` | `keeper_manifest.core.domains.enterprise.scim_diff` |
| `keeper_manifest/core/secret_scanner_diff.py` | `keeper_manifest.core.domains.pam.secret_scanner_diff` |
| `keeper_manifest/core/secrets_sync_diff.py` | `keeper_manifest.core.domains.pam.secrets_sync_diff` |
| `keeper_manifest/core/sharing_diff.py` | `keeper_manifest.core.domains.vault.sharing_diff` |
| `keeper_manifest/core/siem_diff.py` | `keeper_manifest.core.domains.integrations.siem_diff` |
| `keeper_manifest/core/slack_gate_diff.py` | `keeper_manifest.core.domains.integrations.slack_gate_diff` |
| `keeper_manifest/core/spiffe_diff.py` | `keeper_manifest.core.domains.spiffe.spiffe_diff` |
| `keeper_manifest/core/trust_chain_diff.py` | `keeper_manifest.core.domains.compliance.trust_chain_diff` |
| `keeper_manifest/core/tunnel_diff.py` | `keeper_manifest.core.domains.pam.tunnel_diff` |
| `keeper_manifest/core/vault_diff.py` | `keeper_manifest.core.domains.vault.vault_diff` |
| `keeper_manifest/core/workflow_diff.py` | `keeper_manifest.core.domains.workflow.workflow_diff` |
| `keeper_manifest/core/workflow_gate_diff.py` | `keeper_manifest.core.domains.workflow.workflow_gate_diff` |
