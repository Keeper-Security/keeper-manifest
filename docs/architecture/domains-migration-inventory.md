# core/domains migration inventory

This page is an **inventory only**. No Python file under `keeper_manifest/core/` was moved, renamed, or deleted to produce it. The table is decision input for consolidating the flat `keeper_manifest/core/models_*.py` and `keeper_manifest/core/*_diff.py` surface with the nested `keeper_manifest/core/domains/` tree. **Whether and when to retire the flat shims is a human call** - this document does not prescribe a migration schedule.

## Key finding

**101 of the 105 flat modules are single-line import shims** that re-export from `keeper_manifest/core/domains/`. Example:

```python
"""Import shim - moved to keeper_manifest.core.domains.integrations.models_mcp (P2 #16)."""

from keeper_manifest.core.domains.integrations.models_mcp import *  # noqa: F401,F403
```

So **`core/domains/` is already the canonical location**; the flat modules are a back-compat surface. The migration problem is not “reconcile two competing implementations” but **retire 101 back-compat shims once consumers have migrated** to domain paths (or to package-level re-exports).

Only **four** flat modules contain real implementation code (no domains twin for three of them):

| Flat module | Lines (approx.) | Domains twin |
| --- | ---: | --- |
| `core/models_apply_envelope.py` | 117 | none |
| `core/models_k8s_eso.py` | 125 | none |
| `core/models_terraform.py` | 107 | none |
| `core/mcp_diff.py` | 50 | none |

Exactly **one** domains module has no flat twin: `core/domains/vault/sharing_diff_helpers.py`.

## Methodology

Importer counts are **file counts** (`rg -l … | wc -l`), not line counts. For each flat stem, flat-path importers match:

```text
from keeper_manifest.core.<stem> import
import keeper_manifest.core.<stem>
```

Domains-path importers use the parallel `keeper_manifest.core.domains…` module path.

**Structural floor:** domains importer counts carry a baseline of **2-3 files** per duplicate row because each canonical module is imported by its own flat shim and by the domain package `__init__.py` re-export (and sometimes an extra intra-domain import). Subtract that floor when estimating **real external** consumers that have already migrated off the flat path.

Flat modules were enumerated with:

```bash
ls keeper_manifest/core/models_*.py keeper_manifest/core/*_diff.py
find keeper_manifest/core/domains -name '*.py' -not -name '__init__.py'
```

## Inventory

| Flat path | Domains counterpart | Importers (flat) | Importers (domains) | Status |
| --- | --- | ---: | ---: | --- |
| `keeper_manifest/core/agent_kit_diff.py` | `keeper_manifest/core/domains/ai/agent_kit_diff.py` | 3 | 2 | `duplicate` |
| `keeper_manifest/core/agent_memory_policy_diff.py` | `keeper_manifest/core/domains/ai/agent_memory_policy_diff.py` | 3 | 2 | `duplicate` |
| `keeper_manifest/core/agentic_skill_policy_diff.py` | `keeper_manifest/core/domains/ai/agentic_skill_policy_diff.py` | 3 | 2 | `duplicate` |
| `keeper_manifest/core/ai_act_diff.py` | `keeper_manifest/core/domains/ai/ai_act_diff.py` | 3 | 2 | `duplicate` |
| `keeper_manifest/core/ai_agent_diff.py` | `keeper_manifest/core/domains/ai/ai_agent_diff.py` | 3 | 2 | `duplicate` |
| `keeper_manifest/core/ai_policy_diff.py` | `keeper_manifest/core/domains/ai/ai_policy_diff.py` | 4 | 2 | `duplicate` |
| `keeper_manifest/core/ai_token_diff.py` | `keeper_manifest/core/domains/ai/ai_token_diff.py` | 4 | 2 | `duplicate` |
| `keeper_manifest/core/automator_diff.py` | `keeper_manifest/core/domains/automation/automator_diff.py` | 2 | 2 | `duplicate` |
| `keeper_manifest/core/cloud_jit_diff.py` | `keeper_manifest/core/domains/jit/cloud_jit_diff.py` | 3 | 2 | `duplicate` |
| `keeper_manifest/core/cmmc_diff.py` | `keeper_manifest/core/domains/compliance/cmmc_diff.py` | 4 | 2 | `duplicate` |
| `keeper_manifest/core/compliance_diff.py` | `keeper_manifest/core/domains/compliance/compliance_diff.py` | 4 | 2 | `duplicate` |
| `keeper_manifest/core/connection_profile_diff.py` | `keeper_manifest/core/domains/pam/connection_profile_diff.py` | 4 | 2 | `duplicate` |
| `keeper_manifest/core/cspm_diff.py` | `keeper_manifest/core/domains/compliance/cspm_diff.py` | 3 | 2 | `duplicate` |
| `keeper_manifest/core/db_access_diff.py` | `keeper_manifest/core/domains/pam/db_access_diff.py` | 3 | 2 | `duplicate` |
| `keeper_manifest/core/device_approval_diff.py` | `keeper_manifest/core/domains/enterprise/device_approval_diff.py` | 2 | 2 | `duplicate` |
| `keeper_manifest/core/dora_diff.py` | `keeper_manifest/core/domains/compliance/dora_diff.py` | 4 | 2 | `duplicate` |
| `keeper_manifest/core/email_diff.py` | `keeper_manifest/core/domains/integrations/email_diff.py` | 3 | 2 | `duplicate` |
| `keeper_manifest/core/enterprise_api_key_diff.py` | `keeper_manifest/core/domains/enterprise/enterprise_api_key_diff.py` | 4 | 2 | `duplicate` |
| `keeper_manifest/core/enterprise_diff.py` | `keeper_manifest/core/domains/enterprise/enterprise_diff.py` | 11 | 2 | `duplicate` |
| `keeper_manifest/core/epm_diff.py` | `keeper_manifest/core/domains/pam/epm_diff.py` | 3 | 2 | `duplicate` |
| `keeper_manifest/core/evidence_stream_diff.py` | `keeper_manifest/core/domains/compliance/evidence_stream_diff.py` | 4 | 2 | `duplicate` |
| `keeper_manifest/core/gateway_ha_diff.py` | `keeper_manifest/core/domains/pam/gateway_ha_diff.py` | 3 | 2 | `duplicate` |
| `keeper_manifest/core/integrations_events_diff.py` | `keeper_manifest/core/domains/integrations/integrations_events_diff.py` | 4 | 2 | `duplicate` |
| `keeper_manifest/core/integrations_identity_diff.py` | `keeper_manifest/core/domains/integrations/integrations_identity_diff.py` | 4 | 2 | `duplicate` |
| `keeper_manifest/core/itsm_gate_diff.py` | `keeper_manifest/core/domains/integrations/itsm_gate_diff.py` | 3 | 2 | `duplicate` |
| `keeper_manifest/core/jit_access_diff.py` | `keeper_manifest/core/domains/jit/jit_access_diff.py` | 1 | 2 | `duplicate` |
| `keeper_manifest/core/keeper_drive_diff.py` | `keeper_manifest/core/domains/vault/keeper_drive_diff.py` | 4 | 2 | `duplicate` |
| `keeper_manifest/core/ksm_diff.py` | `keeper_manifest/core/domains/ksm/ksm_diff.py` | 6 | 2 | `duplicate` |
| `keeper_manifest/core/mcp_allowlist_diff.py` | `keeper_manifest/core/domains/integrations/mcp_allowlist_diff.py` | 3 | 2 | `duplicate` |
| `keeper_manifest/core/mcp_diff.py` | ` - ` | 3 | - | `flat-only` |
| `keeper_manifest/core/models_agent_kit.py` | `keeper_manifest/core/domains/ai/models_agent_kit.py` | 4 | 3 | `duplicate` |
| `keeper_manifest/core/models_agent_memory_policy.py` | `keeper_manifest/core/domains/ai/models_agent_memory_policy.py` | 4 | 3 | `duplicate` |
| `keeper_manifest/core/models_agentic_skill_policy.py` | `keeper_manifest/core/domains/ai/models_agentic_skill_policy.py` | 4 | 3 | `duplicate` |
| `keeper_manifest/core/models_ai_act.py` | `keeper_manifest/core/domains/ai/models_ai_act.py` | 4 | 3 | `duplicate` |
| `keeper_manifest/core/models_ai_agent.py` | `keeper_manifest/core/domains/ai/models_ai_agent.py` | 6 | 3 | `duplicate` |
| `keeper_manifest/core/models_ai_policy.py` | `keeper_manifest/core/domains/ai/models_ai_policy.py` | 6 | 3 | `duplicate` |
| `keeper_manifest/core/models_ai_token.py` | `keeper_manifest/core/domains/ai/models_ai_token.py` | 7 | 3 | `duplicate` |
| `keeper_manifest/core/models_apply_envelope.py` | ` - ` | 5 | - | `flat-only` |
| `keeper_manifest/core/models_automator.py` | `keeper_manifest/core/domains/automation/models_automator.py` | 4 | 3 | `duplicate` |
| `keeper_manifest/core/models_cloud_jit.py` | `keeper_manifest/core/domains/jit/models_cloud_jit.py` | 4 | 3 | `duplicate` |
| `keeper_manifest/core/models_cmmc.py` | `keeper_manifest/core/domains/compliance/models_cmmc.py` | 5 | 3 | `duplicate` |
| `keeper_manifest/core/models_compliance.py` | `keeper_manifest/core/domains/compliance/models_compliance.py` | 5 | 3 | `duplicate` |
| `keeper_manifest/core/models_connection_profile.py` | `keeper_manifest/core/domains/pam/models_connection_profile.py` | 5 | 3 | `duplicate` |
| `keeper_manifest/core/models_cspm.py` | `keeper_manifest/core/domains/compliance/models_cspm.py` | 4 | 3 | `duplicate` |
| `keeper_manifest/core/models_db_access.py` | `keeper_manifest/core/domains/pam/models_db_access.py` | 4 | 3 | `duplicate` |
| `keeper_manifest/core/models_device_approval.py` | `keeper_manifest/core/domains/enterprise/models_device_approval.py` | 4 | 3 | `duplicate` |
| `keeper_manifest/core/models_dora.py` | `keeper_manifest/core/domains/compliance/models_dora.py` | 5 | 3 | `duplicate` |
| `keeper_manifest/core/models_email.py` | `keeper_manifest/core/domains/integrations/models_email.py` | 4 | 3 | `duplicate` |
| `keeper_manifest/core/models_enterprise.py` | `keeper_manifest/core/domains/enterprise/models_enterprise.py` | 20 | 3 | `duplicate` |
| `keeper_manifest/core/models_enterprise_api_key.py` | `keeper_manifest/core/domains/enterprise/models_enterprise_api_key.py` | 8 | 3 | `duplicate` |
| `keeper_manifest/core/models_epm.py` | `keeper_manifest/core/domains/pam/models_epm.py` | 4 | 3 | `duplicate` |
| `keeper_manifest/core/models_evidence_stream.py` | `keeper_manifest/core/domains/compliance/models_evidence_stream.py` | 5 | 3 | `duplicate` |
| `keeper_manifest/core/models_gateway_ha.py` | `keeper_manifest/core/domains/pam/models_gateway_ha.py` | 4 | 3 | `duplicate` |
| `keeper_manifest/core/models_integrations_events.py` | `keeper_manifest/core/domains/integrations/models_integrations_events.py` | 6 | 3 | `duplicate` |
| `keeper_manifest/core/models_integrations_identity.py` | `keeper_manifest/core/domains/integrations/models_integrations_identity.py` | 6 | 3 | `duplicate` |
| `keeper_manifest/core/models_itsm_gate.py` | `keeper_manifest/core/domains/integrations/models_itsm_gate.py` | 4 | 3 | `duplicate` |
| `keeper_manifest/core/models_jit.py` | `keeper_manifest/core/domains/jit/models_jit.py` | 6 | 3 | `duplicate` |
| `keeper_manifest/core/models_k8s_eso.py` | ` - ` | 6 | - | `flat-only` |
| `keeper_manifest/core/models_keeper_drive.py` | `keeper_manifest/core/domains/vault/models_keeper_drive.py` | 7 | 3 | `duplicate` |
| `keeper_manifest/core/models_keeper_manifest_spec.py` | `keeper_manifest/core/domains/spec/models_keeper_manifest_spec.py` | 8 | 2 | `duplicate` |
| `keeper_manifest/core/models_ksm.py` | `keeper_manifest/core/domains/ksm/models_ksm.py` | 16 | 3 | `duplicate` |
| `keeper_manifest/core/models_mcp.py` | `keeper_manifest/core/domains/integrations/models_mcp.py` | 5 | 2 | `duplicate` |
| `keeper_manifest/core/models_mcp_allowlist.py` | `keeper_manifest/core/domains/integrations/models_mcp_allowlist.py` | 4 | 3 | `duplicate` |
| `keeper_manifest/core/models_msp.py` | `keeper_manifest/core/domains/msp/models_msp.py` | 2 | 2 | `duplicate` |
| `keeper_manifest/core/models_msp_target_admin_bootstrap.py` | `keeper_manifest/core/domains/msp/models_msp_target_admin_bootstrap.py` | 18 | 3 | `duplicate` |
| `keeper_manifest/core/models_nhi.py` | `keeper_manifest/core/domains/ai/models_nhi.py` | 6 | 3 | `duplicate` |
| `keeper_manifest/core/models_pam_extended.py` | `keeper_manifest/core/domains/pam/models_pam_extended.py` | 7 | 3 | `duplicate` |
| `keeper_manifest/core/models_pipeline_env.py` | `keeper_manifest/core/domains/pam/models_pipeline_env.py` | 4 | 3 | `duplicate` |
| `keeper_manifest/core/models_policy.py` | `keeper_manifest/core/domains/policy/models_policy.py` | 11 | 2 | `duplicate` |
| `keeper_manifest/core/models_pqc.py` | `keeper_manifest/core/domains/compliance/models_pqc.py` | 5 | 3 | `duplicate` |
| `keeper_manifest/core/models_privileged_access.py` | `keeper_manifest/core/domains/pam/models_privileged_access.py` | 5 | 3 | `duplicate` |
| `keeper_manifest/core/models_rotation.py` | `keeper_manifest/core/domains/pam/models_rotation.py` | 7 | 2 | `duplicate` |
| `keeper_manifest/core/models_saas_rotation.py` | `keeper_manifest/core/domains/pam/models_saas_rotation.py` | 5 | 3 | `duplicate` |
| `keeper_manifest/core/models_scim.py` | `keeper_manifest/core/domains/enterprise/models_scim.py` | 4 | 3 | `duplicate` |
| `keeper_manifest/core/models_secret_scanner.py` | `keeper_manifest/core/domains/pam/models_secret_scanner.py` | 4 | 3 | `duplicate` |
| `keeper_manifest/core/models_secrets_sync.py` | `keeper_manifest/core/domains/pam/models_secrets_sync.py` | 5 | 3 | `duplicate` |
| `keeper_manifest/core/models_siem.py` | `keeper_manifest/core/domains/integrations/models_siem.py` | 7 | 3 | `duplicate` |
| `keeper_manifest/core/models_slack_gate.py` | `keeper_manifest/core/domains/integrations/models_slack_gate.py` | 5 | 3 | `duplicate` |
| `keeper_manifest/core/models_spiffe.py` | `keeper_manifest/core/domains/spiffe/models_spiffe.py` | 7 | 3 | `duplicate` |
| `keeper_manifest/core/models_terraform.py` | ` - ` | 7 | - | `flat-only` |
| `keeper_manifest/core/models_trust_chain.py` | `keeper_manifest/core/domains/compliance/models_trust_chain.py` | 4 | 3 | `duplicate` |
| `keeper_manifest/core/models_tunnel.py` | `keeper_manifest/core/domains/pam/models_tunnel.py` | 5 | 3 | `duplicate` |
| `keeper_manifest/core/models_vault_sharing.py` | `keeper_manifest/core/domains/vault/models_vault_sharing.py` | 3 | 2 | `duplicate` |
| `keeper_manifest/core/models_workflow.py` | `keeper_manifest/core/domains/workflow/models_workflow.py` | 7 | 3 | `duplicate` |
| `keeper_manifest/core/models_workflow_gate.py` | `keeper_manifest/core/domains/workflow/models_workflow_gate.py` | 4 | 3 | `duplicate` |
| `keeper_manifest/core/msp_diff.py` | `keeper_manifest/core/domains/msp/msp_diff.py` | 7 | 2 | `duplicate` |
| `keeper_manifest/core/msp_target_admin_bootstrap_diff.py` | `keeper_manifest/core/domains/msp/msp_target_admin_bootstrap_diff.py` | 10 | 2 | `duplicate` |
| `keeper_manifest/core/nhi_diff.py` | `keeper_manifest/core/domains/ai/nhi_diff.py` | 3 | 2 | `duplicate` |
| `keeper_manifest/core/pam_extended_diff.py` | `keeper_manifest/core/domains/pam/pam_extended_diff.py` | 5 | 2 | `duplicate` |
| `keeper_manifest/core/pipeline_env_diff.py` | `keeper_manifest/core/domains/pam/pipeline_env_diff.py` | 3 | 2 | `duplicate` |
| `keeper_manifest/core/pqc_diff.py` | `keeper_manifest/core/domains/compliance/pqc_diff.py` | 3 | 2 | `duplicate` |
| `keeper_manifest/core/privileged_access_diff.py` | `keeper_manifest/core/domains/pam/privileged_access_diff.py` | 3 | 2 | `duplicate` |
| `keeper_manifest/core/saas_rotation_diff.py` | `keeper_manifest/core/domains/pam/saas_rotation_diff.py` | 2 | 2 | `duplicate` |
| `keeper_manifest/core/scim_diff.py` | `keeper_manifest/core/domains/enterprise/scim_diff.py` | 4 | 2 | `duplicate` |
| `keeper_manifest/core/secret_scanner_diff.py` | `keeper_manifest/core/domains/pam/secret_scanner_diff.py` | 3 | 2 | `duplicate` |
| `keeper_manifest/core/secrets_sync_diff.py` | `keeper_manifest/core/domains/pam/secrets_sync_diff.py` | 2 | 2 | `duplicate` |
| `keeper_manifest/core/sharing_diff.py` | `keeper_manifest/core/domains/vault/sharing_diff.py` | 13 | 2 | `duplicate` |
| `keeper_manifest/core/siem_diff.py` | `keeper_manifest/core/domains/integrations/siem_diff.py` | 3 | 2 | `duplicate` |
| `keeper_manifest/core/slack_gate_diff.py` | `keeper_manifest/core/domains/integrations/slack_gate_diff.py` | 3 | 2 | `duplicate` |
| `keeper_manifest/core/spiffe_diff.py` | `keeper_manifest/core/domains/spiffe/spiffe_diff.py` | 3 | 2 | `duplicate` |
| `keeper_manifest/core/trust_chain_diff.py` | `keeper_manifest/core/domains/compliance/trust_chain_diff.py` | 3 | 2 | `duplicate` |
| `keeper_manifest/core/tunnel_diff.py` | `keeper_manifest/core/domains/pam/tunnel_diff.py` | 2 | 2 | `duplicate` |
| `keeper_manifest/core/vault_diff.py` | `keeper_manifest/core/domains/vault/vault_diff.py` | 7 | 2 | `duplicate` |
| `keeper_manifest/core/workflow_diff.py` | `keeper_manifest/core/domains/workflow/workflow_diff.py` | 5 | 2 | `duplicate` |
| `keeper_manifest/core/workflow_gate_diff.py` | `keeper_manifest/core/domains/workflow/workflow_gate_diff.py` | 4 | 2 | `duplicate` |
| ` - ` | `keeper_manifest/core/domains/vault/sharing_diff_helpers.py` | - | 2 | `domains-only` |

**Summary:** 105 flat modules enumerated - **101** `duplicate`, **4** `flat-only`, **1** `domains-only` (**106** table rows; the `domains-only` row has no flat counterpart).
