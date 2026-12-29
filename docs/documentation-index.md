# Documentation index

Keeper Manifest customer-facing documentation, grouped by the same journey as the site navigation.

## Home

- [Keeper Manifest](index.md)

## This page

- [Documentation index](documentation-index.md)

## Getting started

- [Keeper Manifest Reviewer Guide](DEMO_BUNDLE.md)
- [Agent runbook - Keeper Manifest](start/AGENT_RUNBOOK.md)
- [Keeper Manifest demo, hands-on walkthrough](start/DEMO.md)
- [Installation](start/INSTALLATION.md)
- [Login helper contract](start/LOGIN.md)
- [Migrating an existing codebase to KSM](start/MIGRATION.md)
- [Keeper Manifest modes of operation](start/MODES.md)
- [Quick Start](start/QUICK_START.md)
- [Onboarding for Keeper Engineers](start/onboarding.md)
- [Snapshotting an Existing Keeper Tenant](start/snapshot-existing-tenant.md)

## Concepts

- [Family maturity](concepts/family-maturity.md)
- [Mental Model](concepts/mental-model.md)
- [Provider Modes](concepts/provider-modes.md)
- [Glossary](glossary.md)

## Use cases

- [Use cases - find your role](use-cases/README.md)
- [Keeper Manifest - MSP Showcase Walkthrough](use-cases/SHOWCASE.md)
- [AI Platform Lead - non-human principals, MCP governance, guarded execution](use-cases/ai-agent-platform.md)
- [AI Assistant Integration](use-cases/ai-assistant-mcp.md)
- [Compliance Engineer - evidence bundles, profiles, and streaming contracts](use-cases/compliance-engineer.md)
- [Identity / Compliance Officer - teams, roles, SCIM pushes, refusal posture](use-cases/identity-compliance.md)
- [KSM Owner / DevSecOps - SDK apps, configs, downstream automation identities](use-cases/ksm-owner.md)
- [MSP Administrator - managed companies plus per-customer Keeper governance](use-cases/msp-administrator.md)
- [MSP - Managed Companies](use-cases/msp-managed-companies.md)
- [PAM Administrator](use-cases/pam-administrator.md)
- [Platform / DevOps](use-cases/platform-devops-cicd.md)
- [Secrets / KSM Owner](use-cases/secrets-ksm-owner.md)
- [Security & Compliance](use-cases/security-and-compliance.md)
- [Security Architect / CISO - policy spine across every Keeper plane](use-cases/security-architect.md)
- [Vault / Records Administrator - folders, ACLs, and sharing graphs](use-cases/vault-records-admin.md)

## Operations

- [Releasing](operations/RELEASING.md)
- [Adopt an Existing Tenant](operations/adopt-existing-tenant.md)
- [Audit & Verify](operations/audit-and-verify.md)
- [Compliance Bundles](operations/compliance-bundles.md)
- [Drift Watch](operations/drift-watch.md)
- [File Locking](operations/file-locking.md)
- [Observability](operations/observability.md)
- [Orient](operations/orient.md)
- [OUTPUT_CONTRACT v1.2 runbook](operations/output-contract-runbook.md)
- [Reports](operations/reports.md)
- [Safer change, recreate, and migrations](operations/safer-change-and-migrations.md)
- [Testing Notes](operations/testing.md)
- Runbooks
  - [Routine Verification](operations/runbooks/01-routine-verification.md)
  - [Incident: Suspect Marker](operations/runbooks/02-incident-suspect-marker.md)
  - [Rollback After Failed Import](operations/runbooks/03-rollback-after-failed-import.md)

## Capabilities

- [Capability Matrix - Commander 91c88da5 (detached)](capabilities/CAPABILITY_MATRIX.md)
- [Keeper Manifest - managed surfaces today](capabilities/CAPABILITY_STATUS.md)
- [Commander dependency pin](capabilities/COMMANDER.md)
- [Commander 18.1.0 Delta](capabilities/COMMANDER_18.1.0_DELTA.md)
- [Commander 18.1.6 Delta](capabilities/COMMANDER_18.1.6_DELTA.md)
- [Commander 18.1.9 Delta](capabilities/COMMANDER_18.1.9_DELTA.md)
- [Commander 18.1.11 Delta](capabilities/COMMANDER_18.1.11_DELTA.md)
- [Commander 18.1.12 Delta](capabilities/COMMANDER_18.1.12_DELTA.md)
- [Commander 18.2.0 Delta](capabilities/COMMANDER_18.2.0_DELTA.md)
- [Commander 18.2.1 Delta](capabilities/COMMANDER_18.2.1_DELTA.md)
- [Commander 18.2.2 Delta](capabilities/COMMANDER_18.2.2_DELTA.md)
- [Commander Feature Coverage](capabilities/COMMANDER_COVERAGE.md)
- [Commander Service Mode](capabilities/COMMANDER_SERVICE_MODE.md)
- [Compatibility matrix](capabilities/COMPATIBILITY.md)
- [Keeper Manifest capability matrix](capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md)
- [Live Test Results](capabilities/LIVE_TEST_RESULTS.md)
- [Keeper Manifest Next Work](capabilities/ROADMAP.md)
- [Keeper Manifest capability tour](capabilities/TOUR.md)

## Manifest families

- [Database access policy - session rules for KeeperDB-backed database paths](families/DB_ACCESS_POLICY.md)
- [Discover unmanaged PAM rows - from exported JSON to adoption stubs](families/DISCOVERY.md)
- [Drift watch - periodic plan loop for Git-reviewable PAM drift](families/DRIFT_WATCH.md)
- [EPM policy - endpoint privilege rules as data](families/EPM_POLICY.md)
- [JIT policies (jit-access.v1) - governance layer on PAM jit_settings](families/JIT_ACCESS.md)
- [keeper-manifest run - exec wrapper with manifest-scoped identity](families/KEEPER_MANIFEST_RUN.md)
- [Bootstrap KSM - first application, share, and client config](families/KSM_BOOTSTRAP.md)
- [KSM integration - login helper, SecretStore, and declarative apps](families/KSM_INTEGRATION.md)
- [NHI governance program - why manifests matter for non-human identities](families/NHI_GOVERNANCE.md)
- [Personal shared-folder candidates - governance report, not a manifest family](families/PERSONAL_SHARED_REPORT.md)
- [Rotation policy - scheduled credential rotation beside PAM topology](families/ROTATION_POLICY.md)
- [keeper-manifest-spec.v1](families/keeper-manifest-spec.v1.md)
- [Vault Sharing](families/vault-sharing.md)

## Integrations

- [AI and automation hosts - MCP, LangChain, and bus patterns](integrations/AI_INTEGRATION.md)
- [Multi-cloud JIT federation - cloud-jit.v1 intent](integrations/CLOUD_JIT_FEDERATION.md)
- [Crossplane - manifest-first composites](integrations/CROSSPLANE_INTEGRATION.md)
- [CSPM remediation bridge - findings into manifest intents](integrations/CSPM_REMEDIATION.md)
- [GitHub Actions - validate and plan in pull requests](integrations/GITHUB_ACTIONS.md)
- [GitOps convergence - Argo CD, Flux, and scripted sync](integrations/GITOPS_INTEGRATION.md)
- [Integration roadmap - surfaced repositories and readiness work](integrations/INTEGRATION_ROADMAP.md)
- [ITSM approval gate - ServiceNow and Jira Service Management](integrations/ITSM_APPROVAL_GATE.md)
- [Kubernetes External Secrets Operator - manifest to ClusterSecretStore and ExternalSecret](integrations/K8S_ESO_INTEGRATION.md)
- [Pipeline ephemeral environments - lifecycle-bound CI credentials (pipeline-ephemeral-environment.v1)](integrations/PIPELINE_EPHEMERAL.md)
- [Pre-commit intercept - block plaintext secrets before push](integrations/PRE_COMMIT_INTERCEPT.md)
- [Pulumi dynamic provider - plan/apply through Infrastructure-as-Programs](integrations/PULUMI_PROVIDER.md)
- [Secret scanner bridge - GitHub Advanced Security findings into Keeper rotation intent](integrations/SECRET_SCANNER_BRIDGE.md)
- [SIEM integration manifests - audit-alert webhook routing (keeper-siem.v1)](integrations/SIEM_INTEGRATION.md)
- [Slack approval gate (slack-approval-gate.v1)](integrations/SLACK_APPROVAL_GATE.md)
- [Terraform and OpenTofu - infra plus Keeper intent side by side](integrations/TERRAFORM_INTEGRATION.md)
- [Ticket-gated GitOps applies - Jira and ServiceNow checks in sync.sh](integrations/TICKET_GATE.md)
- [Which Tool When](integrations/WHICH_TOOL_WHEN.md)
- [PAM workflow gate (workflow-gate.v1) vs keeper-workflow.v1](integrations/WORKFLOW_GATE.md)
- [Agent Broker (run)](integrations/agent-broker-run.md)
- [Migration path - Keeper migration tool run-dirs into manifests](integrations/migration-from-raw-migrate.md)
- [Pre-commit Hook](integrations/pre-commit-hook.md)
- [Terraform interop](about/TERRAFORM_INTEROP.md)

## MCP and agents

- [Keeper Security Agent Kit (keeper-agent-kit.v1)](mcp/AGENT_KIT.md)
- [Keeper Manifest - MCP Secrets Binding (mcp-secrets-binding.v1)](mcp/MCP_SECRETS_BINDING.md)
- [Keeper Manifest MCP Server](mcp/MCP_SERVER.md)
- [MCP positioning (keeper-manifest)](about/MCP_POSITIONING.md)

## AI assistant

- [Overview](ai-assistant/overview.md)
- [Setup](ai-assistant/setup.md)
- [Using with an MCP assistant](ai-assistant/using-with-mcp-assistant.md)

## MSP

- [Keeper Manifest MSP Workflows](msp/README.md)
- [MSP Target-Admin Provisioning Runbook](msp/target-admin-provisioning.md)

## Compliance

- [EU AI Act profile (ai-act-profile.v1)](compliance/AI_ACT_PROFILE.md)
- [CMMC compliance profile (cmmc-profile.v1)](compliance/CMMC_PROFILE.md)
- [Keeper Manifest - Compliance Evidence Bundle (compliance-bundle.v1 + keeper-manifest bundle)](compliance/COMPLIANCE_BUNDLE.md)
- [Keeper Manifest - Continuous Evidence Stream (continuous-evidence-stream.v1)](compliance/CONTINUOUS_EVIDENCE.md)
- [DORA compliance profile (dora-profile.v1)](compliance/DORA_PROFILE.md)
- [Control Mapping Draft](compliance/control-mapping.md)

## Security

- [Keeper Manifest - AI Agent Capability Tokens (ai-token.v1)](security/AI_CAPABILITY_TOKENS.md)
- [AI Coding Agent Security Hardening with Keeper Manifest](security/AI_CODING_AGENT_SECURITY.md)
- [Keeper Manifest - AI Session Policy (keeper-ai-policy.v1)](security/AI_SESSION_POLICY.md)
- [Keeper Manifest - AI Agent Trust Chain (ai-agent-trust-chain.v1)](security/AI_TRUST_CHAIN.md)
- [Keeper Manifest - Policy-as-Code (OPA / Cedar)](security/POLICY_AS_CODE.md)
- [Keeper Manifest - Post-Quantum Cryptography Policy (pqc-policy.v1)](security/PQC_POLICY.md)
- [Keeper Manifest - SPIFFE Workload Identity Binding (spiffe-binding.v1)](security/SPIFFE_BINDING.md)
- [Credential Handling in Manifests](security/credential-handling.md)
- [Minisign Integration Flow](security/minisign-integration-flow.md)
- [--require-output-signature](security/require-output-signature.md)
- [Keeper Manifest Threat Model](security/threat-model.md)

## Architecture

- [Audit Chain](architecture/audit-chain.md)
- [Data Flow](architecture/data-flow.md)
- [Architecture Overview](architecture/overview.md)

## Reference

- [All Commands](reference/CLI_REFERENCE.md)
- [Examples index](reference/EXAMPLES.md)
- [Library API reference (Python)](reference/LIBRARY_API.md)
- [keeper-manifest migrate and keeper-manifest ksm-ref - command reference](reference/MIGRATE.md)
- [Keeper Manifest Semantic Versioning Contract](reference/SEMVER.md)
- [Validation stages and exit codes](reference/VALIDATION_STAGES.md)
- [API Stability](api/stability.md)
- [Authentication Contexts](guides/AUTH_CONTEXTS.md)
- [Combining Manifest Families](guides/COMBINING_FAMILIES.md)

## About

- [What's next for Keeper Manifest](about/WHATS_NEXT.md)
