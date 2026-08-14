# Capability matrix - Keeper Manifest ↔ Keeper-native

For each Keeper Manifest capability this matrix records:

- the Keeper Manifest surface (manifest family / integration / top-level dir / CLI verb),
- the Keeper-native equivalent, sourced from the [public integrations catalog](https://www.keepersecurity.com/integrations.html) or [Commander docs](https://docs.keeper.io/en/v/secrets-manager/commander-cli/overview),
- a verdict: **`overlap`** (same backend, both surfaces exist) / **`extends`** (Keeper Manifest adds a new layer on top of an existing Keeper backend) / **`orthogonal`** (same name, different audience or use case) / **`gap-filled`** (Keeper Manifest has it, Keeper has nothing).

Per-family maturity is canonical in [`docs/CAPABILITY_STATUS.md`](../docs/capabilities/CAPABILITY_STATUS.md). For overlap deep-dives see [`overlap-and-orthogonal.md`](overlap-and-orthogonal.md); for gap-by-gap detail see [`where-keeper-manifest-enhances-keeper.md`](where-keeper-manifest-enhances-keeper.md).

**Support snapshot:** 20 live-supported / 22 preview-or-transport-specific / 16 upstream-gap families.

## Manifest families (58 registered - see [`docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) for the authoritative list)

`SCHEMA_RESOURCE_BY_FAMILY` in [`keeper_manifest/core/schema.py`](../../src/keeper_manifest/core/schema.py) lists **58** families as of 2026-06-10. Posture-style readouts are `keeper-manifest report` verbs (for example `security-audit-report`, `password-report`), not additional manifest `schema:` registrations. Binding semantics: [`docs/CAPABILITY_STATUS.md`](../docs/capabilities/CAPABILITY_STATUS.md), [`docs/COMMANDER.md`](../docs/capabilities/COMMANDER.md).

| Keeper Manifest family | Status | Commander/KSM hook | Keeper-native equivalent | Verdict |
|---|---|---|---|---|
| `pam-environment.v1` | live | `pam config edit/add`, `pam resource edit`, `pam gateway edit` | Keeper Privileged Access Manager / Gateway | extends |
| `keeper-vault-sharing.v1` | live | `share-record` (grant/revoke), `share-folder` (add/remove) | Vault sharing (Commander + product) | overlap |
| `keeper-ksm.v1` | live | `KSMCommand.add_new_v5_app`, `update_app`, `remove_v5_app`, `ksm_app_share_add/update`, `secrets-manager token add` | [Secrets Management](https://www.keepersecurity.com/integrations.html) (KSM SDK languages on catalog) | extends |
| `keeper-vault.v1` | mock+commander | `RecordAddCommand`, `mv`, `rmdir -f`, `share-record`, `share-folder`, `get … --format json` | Vault product core | overlap |
| `msp-environment.v1` | mock+commander | `MSPAddCommand`, `MSPUpdateCommand`, `MSPRemoveCommand` | Managed-company operations (Commander) | extends |
| `msp-target-admin-bootstrap.v1` | mock+commander | target-company enterprise user bootstrap commands | MSP managed-company administration | extends |
| `keeper-enterprise.v1` | mock+commander | stub / `CapabilityError` - `EnterpriseTeamCommand`, enterprise team/user/role management (planned) | [SCIM](https://www.keepersecurity.com/integrations/scim/), IdP / directory tiles | extends |
| `keeper-enterprise-api-key.v1` | live | Enterprise Public API key generate/revoke | Enterprise Public API service accounts | extends |
| `keeper-policy.v1` | live (non-audit) | `enterprise-role --enforcement` (Commander 18.0.0+); audit rows raise `CapabilityError → upstream-gap` | IGA / role-enforcement tiles | extends |
| `keeper-scim.v1` | mock+commander, push-only | `ScimPushCommand` | [SCIM](https://www.keepersecurity.com/integrations/scim/) | extends |
| `keeper-automator.v1` | mock+commander | Automator create/edit/delete/list commands | Keeper Automator endpoints | overlap |
| `rotation-policy.v1` | mock+commander | `PAMCreateRecordRotationCommand` (`pam rotation edit`) | Cloud/directory rotation tiles (e.g. [AWS](https://www.keepersecurity.com/integrations/aws/)) | extends |
| `device-approval.v1` | mock+commander | device approval policy apply path | Device approval policy | extends |
| `jit-access.v1` | mock+commander | none (`pam jit *` absent) | none | gap-filled |
| `keeper-workflow.v1` | live | `pam workflow create / update / delete` | [Jira Workflow](https://www.keepersecurity.com/integrations/jira-workflow/) | orthogonal |
| `keeper-saas-rotation.v1` | live | `pam saas config / set / update` | SaaS password rotation category on [catalog](https://www.keepersecurity.com/integrations.html) | extends |
| `keeper-privileged-access.v1` | mock+commander | ops-first: `pam tunnel` / `pam access`; declarative path `CapabilityError` | Keeper Privileged Access Manager / Gateway | orthogonal |
| `ai-agent.v1` | preview | `CapabilityError` - NHI PAM identity API not GA | AI / MCP tiles on catalog (agent read path; no NHI declarative parity) | gap-filled |
| `nhi-agent.v1` | preview | `CapabilityError` - NHI PAM identity API not GA | none | gap-filled |
| `agent-memory-policy.v1` | mock+schema | `CapabilityError → upstream-gap`; OWASP A3 memory isolation | none | gap-filled |
| `agentic-skill-policy.v1` | mock+schema | `CapabilityError → upstream-gap`; OWASP AST10 skill allowlist | none | gap-filled |
| `mcp-server-allowlist.v1` | mock+schema | `CapabilityError → upstream-gap`; CVE-2025-6514 MCP tool poisoning allowlist | MCP / AI on catalog | gap-filled |
| `keeper-pam-extended.v1` | schema-only | `CapabilityError → upstream-gap` | Keeper Privileged Access Manager / Gateway | extends |
| `keeper-epm.v1` | schema-only | `CapabilityError → upstream-gap` | IGA tiles e.g. [SailPoint](https://www.keepersecurity.com/integrations/sailpoint/) | extends |
| `epm-policy.v1` | schema-only | `CapabilityError → upstream-gap` | IGA / EPM posture | extends |
| `keeper-integrations-events.v1` | schema-only | `CapabilityError → upstream-gap` | SIEM category on [catalog](https://www.keepersecurity.com/integrations.html) | extends |
| `keeper-integrations-identity.v1` | schema-only | `CapabilityError → upstream-gap` | [SCIM](https://www.keepersecurity.com/integrations/scim/) and SSO/IdP tiles | extends |
| `keeper-email.v1` | mock+commander | email-config create/delete; list readback is partial | Email delivery configuration | extends |
| `keeper-k8s-eso.v1` | schema-only | `CapabilityError → upstream-gap` (typed YAML render) | [Kubernetes External Secrets Operator](https://www.keepersecurity.com/integrations/kubernetes-external-secrets-operator/) | orthogonal |
| `keeper-terraform.v1` | schema-only | `CapabilityError → upstream-gap` | [Terraform](https://www.keepersecurity.com/integrations/terraform/) | orthogonal |
| `keeper-siem.v1` | schema-only | `CapabilityError → upstream-gap` | SIEM category on catalog | extends |
| `keeper-tunnel.v1` | schema-only | `CapabilityError → upstream-gap` | Keeper Privileged Access Manager / Gateway | extends |
| `keeper-drive.v1` | schema-only, preview | `CapabilityError → upstream-gap` | none | gap-filled |
| `keeper-agent-kit.v1` | schema-only | `CapabilityError → upstream-gap` | MCP / AI agents on catalog | extends |
| `keeper-manifest-apply-envelope.v1` | mock+commander | multi-context apply wrapper dispatch | Manifest orchestration envelope | extends |
| `keeper-manifest-spec.v1` | mock+commander | store manifests as Vault records | Vault product core | extends |
| `keeper-secrets-sync.v1` | mock+commander | Universal Secrets Sync configuration commands | Universal Secrets Sync | extends |
| `keeper-ai-policy.v1` | schema-only | `CapabilityError → upstream-gap` | none | gap-filled |
| `ai-act-profile.v1` | schema-only | `CapabilityError → upstream-gap` | none | gap-filled |
| `ai-token.v1` | schema-only | `CapabilityError → upstream-gap` | none | gap-filled |
| `ai-agent-trust-chain.v1` | schema-only | `CapabilityError → upstream-gap` | none | gap-filled |
| `cloud-jit.v1` | schema-only | `CapabilityError → upstream-gap` | none | gap-filled |
| `cmmc-profile.v1` | schema-only | `CapabilityError → upstream-gap` | Compliance / monitoring (catalog) | extends |
| `compliance-bundle.v1` | schema-only | `CapabilityError → upstream-gap` | Commander reporting + compliance posture | extends |
| `pam-connection-profile.v1` | schema-only | `CapabilityError → upstream-gap` | Keeper Privileged Access Manager / Gateway | extends |
| `cspm-remediation.v1` | schema-only | `CapabilityError → upstream-gap` | [Wiz](https://www.keepersecurity.com/integrations/wiz/) | extends |
| `db-access-policy.v1` | schema-only | `CapabilityError → upstream-gap` | Keeper Privileged Access Manager / Gateway | extends |
| `dora-profile.v1` | schema-only | `CapabilityError → upstream-gap` | none | gap-filled |
| `continuous-evidence-stream.v1` | schema-only | `CapabilityError → upstream-gap` | SIEM category on catalog | extends |
| `gateway-ha.v1` | schema-only | `CapabilityError → upstream-gap` | Keeper Privileged Access Manager / Gateway | extends |
| `itsm-approval-gate.v1` | schema-only | `CapabilityError → upstream-gap` | [Jira ITSM](https://www.keepersecurity.com/integrations/jira-itsm/), [ServiceNow](https://www.keepersecurity.com/integrations/servicenow/) | orthogonal |
| `mcp-secrets-binding.v1` | schema-only | `CapabilityError → upstream-gap` | MCP / AI on catalog | extends |
| `pipeline-ephemeral-environment.v1` | schema-only | `CapabilityError → upstream-gap` | DevOps CI tiles on catalog | extends |
| `pqc-policy.v1` | schema-only | `CapabilityError → upstream-gap` | none | gap-filled |
| `secret-scanner-bridge.v1` | schema-only | `CapabilityError → upstream-gap` | DevOps / GitHub ecosystem on catalog | extends |
| `slack-approval-gate.v1` | schema-only | `CapabilityError → upstream-gap` | [Slack](https://www.keepersecurity.com/integrations/slack/) | orthogonal |
| `spiffe-binding.v1` | schema-only | `CapabilityError → upstream-gap` | none | gap-filled |
| `workflow-gate.v1` | schema-only | `CapabilityError → upstream-gap` | [Jira Workflow](https://www.keepersecurity.com/integrations/jira-workflow/) | orthogonal |

Module map: PAM env / legacy bundle in [`manifest.py`](../../src/keeper_manifest/core/manifest.py); vault + sharing in [`vault_models.py`](../../src/keeper_manifest/core/vault_models.py) / [`sharing_models.py`](../../src/keeper_manifest/core/sharing_models.py); KSM / MSP / enterprise / SCIM in [`models_ksm.py`](../../src/keeper_manifest/core/models_ksm.py) / [`msp_models.py`](../../src/keeper_manifest/core/msp_models.py) / [`models_enterprise.py`](../../src/keeper_manifest/core/models_enterprise.py) / [`models_scim.py`](../../src/keeper_manifest/core/models_scim.py); rotation / JIT / workflow / SaaS / privileged / policy in [`models_rotation.py`](../../src/keeper_manifest/core/models_rotation.py) / [`models_jit.py`](../../src/keeper_manifest/core/models_jit.py) / [`models_workflow.py`](../../src/keeper_manifest/core/models_workflow.py) / [`models_saas_rotation.py`](../../src/keeper_manifest/core/models_saas_rotation.py) / [`models_privileged_access.py`](../../src/keeper_manifest/core/models_privileged_access.py) / [`models_policy.py`](../../src/keeper_manifest/core/models_policy.py); preview families in [`models_ai_agent.py`](../../src/keeper_manifest/core/models_ai_agent.py) / [`models_nhi.py`](../../src/keeper_manifest/core/models_nhi.py) / [`models_pam_extended.py`](../../src/keeper_manifest/core/models_pam_extended.py) / [`models_keeper_drive.py`](../../src/keeper_manifest/core/models_keeper_drive.py); AI guardrails in [`models_agent_memory_policy.py`](../../src/keeper_manifest/core/models_agent_memory_policy.py) / [`models_agentic_skill_policy.py`](../../src/keeper_manifest/core/models_agentic_skill_policy.py); schema-only `models_*` under [`keeper_manifest/core/`](../../src/keeper_manifest/core/).

## Integrations layer (`keeper_manifest/integrations/`)

| Keeper Manifest integration | Function | Keeper-native equivalent | Verdict |
|---|---|---|---|
| `langchain` | LangChain `BaseTool` wrapping `keeper-manifest` subprocess - [langchain.py](../../src/keeper_manifest/integrations/langchain.py) | none | gap-filled |
| `eso_bridge` | ESO webhook server resolving `uid_ref` via KSM / Commander - [eso_bridge.py](../../src/keeper_manifest/integrations/eso_bridge.py) | [Kubernetes External Secrets Operator](https://www.keepersecurity.com/integrations/kubernetes-external-secrets-operator/) backend only | extends |
| `cspm_bridge` | Wiz/Orca/Lacework webhook → manifest / PR - [cspm_bridge.py](../../src/keeper_manifest/integrations/cspm_bridge.py) | [Wiz](https://www.keepersecurity.com/integrations/wiz/) | extends |
| `secret_scanner_bridge` | GitHub secret-scanning webhook → rotation - [secret_scanner_bridge.py](../../src/keeper_manifest/integrations/secret_scanner_bridge.py) | DevOps / GitHub tiles on catalog | extends |
| `slack_gate` | Slack Web API approval poll before `apply` - [slack_gate.py](../../src/keeper_manifest/integrations/slack_gate.py) | [Slack](https://www.keepersecurity.com/integrations/slack/) | orthogonal |
| `ticket_gate` | Jira / ServiceNow REST gate before `apply` - [ticket_gate.py](../../src/keeper_manifest/integrations/ticket_gate.py) | [Jira Workflow](https://www.keepersecurity.com/integrations/jira-workflow/), [ServiceNow](https://www.keepersecurity.com/integrations/servicenow/) | orthogonal |
| `k8s/eso` | ESO `ClusterSecretStore` / `ExternalSecret` YAML from `keeper-k8s-eso.v1` - [eso.py](../../src/keeper_manifest/integrations/k8s/eso.py) | [Kubernetes External Secrets Operator](https://www.keepersecurity.com/integrations/kubernetes-external-secrets-operator/) | orthogonal |

## Top-level integration dirs

| Keeper Manifest dir | Function | Keeper-native equivalent | Verdict |
|---|---|---|---|
| Backstage plugin | Removed for v0.1.0 | none | removed |
| `crossplane/` | Crossplane XRD / Composition for Keeper PAM | none | gap-filled |
| `kubernetes/` | ArgoCD / ESO / Flux assets; `operator/` CRD prototype | [Kubernetes](https://www.keepersecurity.com/integrations/kubernetes/) (KSM injection only) | orthogonal |
| `pulumi/` | Pulumi dynamic provider `keeper_pam` | none | gap-filled |
| `terraform/` | Terraform module + Keeper Manifest shim | [Terraform](https://www.keepersecurity.com/integrations/terraform/) (KSM read provider only) | orthogonal |
| `scripts/gitops/sync.sh` | GitOps sync helper for manifests | none | gap-filled |

## CLI surfaces (`keeper-manifest` commands)

| Keeper Manifest command | Function | Keeper Commander equivalent | Verdict |
|---|---|---|---|
| `keeper-manifest validate` | Schema / reference / capability staging - [AGENTS.md](../AGENTS.md) | Distributed across Commander subcommands; no unified validate | extends |
| `keeper-manifest plan` | Machine-readable delta + conflict rows | `pam …`, `get`, comparison scripts (no native plan JSON) | extends |
| `keeper-manifest diff` | Field-level diff with redaction | Human-readable Commander output only | extends |
| `keeper-manifest apply` | Executes plan; writes ownership markers | Imperative `pam` / `record` / `share` verbs | extends |
| `keeper-manifest import` | Adoption / markers for unmanaged records | Partial overlaps (`share-record`, etc.); no first-class import contract | extends |
| `keeper-manifest export` | Commander-shaped JSON → portable manifest | none (`pam project export` absent) | gap-filled |
| `keeper-manifest doctor` | Environment / wiring diagnostics | none | gap-filled |
| `keeper-manifest orient` | Operator orientation helper | none | gap-filled |
| `keeper-manifest bootstrap-ksm` | KSM bootstrap helper | Manual `secrets-manager` / console flows | extends |
| `keeper-manifest run` | NHI / AI-token runtime broker | none | gap-filled |
| `keeper-manifest live-smoke` | Committed live harness - [scripts/smoke/README.md](../scripts/smoke/README.md) | none | gap-filled |
| `keeper-manifest bundle` | Packaging helper | none | gap-filled |
| `keeper-manifest discover` | Unmanaged PAM discovery / skeleton emit | none | gap-filled |
| `keeper-manifest drift-watch` | Drift daemon | none | gap-filled |
| `keeper-manifest report password-report` | Password report + leak check | Commander password report | overlap |
| `keeper-manifest report compliance-report` | Compliance report + leak check | Commander compliance report | overlap |
| `keeper-manifest report security-audit-report` | Security audit + leak check | Commander security-audit report | overlap |
| `keeper-manifest report vault-health` | Vault health summary | none / partial Commander queries | extends |
| `keeper-manifest report personal-shared-candidates` | Personal-to-shared promotion candidates | none | gap-filled |
| `keeper-manifest report team-report` | Team report | none | gap-filled |
| `keeper-manifest report team-roles` | Team roles report | none | gap-filled |
| `keeper-manifest report ksm-usage` | KSM usage report | KSM analytics (console / API) | extends |
| `keeper-manifest report role-report` | Role report | none | gap-filled |
| `keeper-manifest mcp serve` (preview) | MCP tools over manifest ops - [docs/MCP_SERVER.md](../docs/mcp/MCP_SERVER.md) | none | gap-filled |

## Roll-up by verdict

Counts aggregate all rows across the four tables (58 manifest-family alignment rows plus integration, top-level directory, and CLI rows = **94** rows). The manifest-family total is audited against `SCHEMA_RESOURCE_BY_FAMILY` by `scripts/coverage/capability_audit.py --fail-on-drift`. Rows are not deduplicated by Keeper backend; one native capability can justify several Keeper Manifest verdicts.

| Verdict | Count | Examples |
|---|---|---|
| `extends` | 44 | `pam-environment.v1`, `keeper-ksm.v1`, `rotation-policy.v1`, `keeper-policy.v1`, `cspm_bridge`, `keeper-manifest plan`, `keeper-manifest apply` |
| `overlap` | 6 | `keeper-vault.v1`, `keeper-vault-sharing.v1`, `keeper-automator.v1`, `keeper-manifest report password-report`, `compliance-report`, `security-audit-report` |
| `orthogonal` | 12 | `keeper-workflow.v1`, `keeper-k8s-eso.v1`, `keeper-terraform.v1`, `slack_gate`, `kubernetes/`, `terraform/` |
| `gap-filled` | 32 | `jit-access.v1`, `nhi-agent.v1`, `keeper-drive.v1`, `agent-memory-policy.v1`, `agentic-skill-policy.v1`, `mcp-server-allowlist.v1`, `keeper-manifest export`, `keeper-manifest discover`, `keeper-manifest mcp serve`, `preview/pulumi/`, `keeper-manifest report personal-shared-candidates` |

## How to read the Status column

- **`live`** - `validate` + `plan` + `apply` with both mock and Commander providers and committed live tests.
- **`mock+commander`** - Commander path exists for plan/apply (or partial) but live tests are absent or blocked by upstream gaps.
- **`preview-gated`** - behaviour requires `KEEPER_MANIFEST_PREVIEW=1` or similar before the Commander hooks land.
- **`schema-only`** - JSON Schema / Pydantic exist for offline `validate`, but `plan` / `apply` raise `CapabilityError` as `upstream-gap`.
- **`preview`** - family or integration carries typed model + preview wiring but is not yet a default-on apply path.

Combine labels when both apply (e.g. `mock+commander, push-only`).

## How to read the Verdict column

- **`overlap`** - Commander already exposes the same report or vault mutation surface; Keeper Manifest primarily adds packaging (redaction, stable exit codes, leak-check enforcement).
- **`extends`** - declarative manifests, batch rotation, SCIM push manifests, KSM app lifecycle wrappers, SIEM/CSPM bridges, and most `keeper-manifest` core verbs that delegate to Commander under the hood.
- **`orthogonal`** - same brand name on the public catalog, different operator or consumer story (Slack end-user vault access vs Slack approval gate; Terraform KSM **read** plugin vs Keeper Manifest **provisioning** shim; Kubernetes secret **injection** vs cluster **operator** reconciling PAM).
- **`gap-filled`** - Keeper Manifest-only operator surfaces where the catalog has no matching integration tile, Commander lacks the cited verb, or both.

## Exit-code mapping when reading `plan` / `apply` output

When `keeper-manifest plan` or `apply` returns exit **5** with `CapabilityError` and a `next_action` string, map that string to the Commander hook the row lists. Exit **4** signals plan conflicts, including `resource_type: capability` rows where `reason` names the missing Commander verb. If the hook column reads `CapabilityError → upstream-gap`, treat the row as schema-only or blocked until Commander or product ships the verb. Exit **2** is overloaded: on `validate` it means schema failure; on `plan` / `diff` it can mean "changes present" (informational for CI). Full table: [`docs/VALIDATION_STAGES.md`](../docs/reference/VALIDATION_STAGES.md).

## In-repo references

[`docs/CAPABILITY_STATUS.md`](../docs/capabilities/CAPABILITY_STATUS.md), [`docs/CAPABILITY_MATRIX.md`](../docs/capabilities/CAPABILITY_MATRIX.md), [`docs/COMMANDER.md`](../docs/capabilities/COMMANDER.md), [`docs/COMMANDER_COVERAGE.md`](../docs/capabilities/COMMANDER_COVERAGE.md), [`docs/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../docs/capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md), [`docs/INTEGRATION_ROADMAP.md`](../docs/integrations/INTEGRATION_ROADMAP.md), [`docs/MCP_SERVER.md`](../docs/mcp/MCP_SERVER.md), [`docs/DRIFT_WATCH.md`](../docs/families/DRIFT_WATCH.md), [`docs/VALIDATION_STAGES.md`](../docs/reference/VALIDATION_STAGES.md), [`AGENTS.md`](../AGENTS.md).
