### Documentation Index

Welcome. This index routes you to Keeper Manifest documentation by purpose. For the published site home, see [`index.md`](index.md).

### Start Here

For first-time readers:

- [Quick Start](./start/QUICK_START.md) — install and first apply against a real Keeper tenant.
- [Installation](./start/INSTALLATION.md) — environment and dependency setup.
- [Hands-on Demo](./start/DEMO.md) — self-paced walkthrough with prerequisites and CLI steps.
- [Snapshot an existing tenant](./start/snapshot-existing-tenant.md) — export Commander-shaped JSON → YAML → validate/plan/apply loop.
- [Onboarding](./start/onboarding.md) — longer engineer orientation across layout, adapters, testing, releases.
- [Login helper](./start/LOGIN.md) — Commander credential helpers for constrained subprocess paths.
- [Agent runbook](./start/AGENT_RUNBOOK.md) — onboarding and workflows for autonomous agents.

### Capability Tour

- **[Capability Tour](./capabilities/TOUR.md)** — a guided walk through what Keeper Manifest does today, grouped by what you're trying to manage. Read this if you're still deciding whether Keeper Manifest is the right tool for a job.

### Modes (CLI · Web UI · MCP · broker)

Pick **how** you drive Keeper Manifest before drilling into families:

- **[Modes](./start/MODES.md)** — terminal workflows, local browser UI, MCP tooling for assistants, and `keeper-manifest run` agent brokerage compared side-by-side.

### Use Cases

Hands-on narratives for teams already on Keeper Commander — PAM admins, MSP operators, vault curators, KSM/DevSecOps owners, identity stewards, AI platform builders, security architects, and compliance engineers. Each mirrors [`CAPABILITY_STATUS.md`](./capabilities/CAPABILITY_STATUS.md):

- **[Use Cases by persona](./use-cases/README.md)** — eight role-based walkthroughs plus common snapshot guidance.

### What's Supported

- [Capability Status](./capabilities/CAPABILITY_STATUS.md) — support classification (`supported`, `preview-gated`, `upstream-gap`).
- [Keeper Manifest capability matrix](./capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) — per-family `validate` / `plan` / `apply` staging.
- [Commander upstream matrix](./capabilities/CAPABILITY_MATRIX.md) — auto-generated Commander verb snapshot (maintainer-maintained extractor).
- [Commander Integration](./capabilities/COMMANDER.md) — version pin, semantics, MSP/vault parity notes.
- [Commander coverage](./capabilities/COMMANDER_COVERAGE.md) — SDK coverage denominator vs Commander surface.
- [Commander service mode](./capabilities/COMMANDER_SERVICE_MODE.md) — service provider boundary.
- [Commander pam-user fix](./capabilities/COMMANDER_FIX_PAMUSER.md) — focussed Commander/PAM fixes.
- [Compatibility](./capabilities/COMPATIBILITY.md) — Python / OS / tenant compatibility.
- [PAM parity program](./capabilities/PAM_PARITY_PROGRAM.md) — PAM verb parity tracker.
- [Roadmap](./capabilities/ROADMAP.md) — near-term sequencing.

### Manifest Families

Per-family manifests, behaviours, designs, and runbooks:

- [DB_ACCESS_POLICY](./families/DB_ACCESS_POLICY.md)
- [Discovery](./families/DISCOVERY.md)
- [Drift watch](./families/DRIFT_WATCH.md)
- [Enterprise write design](./families/ENTERPRISE_WRITE_DESIGN.md)
- [EPM policy](./families/EPM_POLICY.md)
- [Gateway create design](./families/GATEWAY_CREATE_DESIGN.md)
- [JIT access](./families/JIT_ACCESS.md)
- [JIT design](./families/JIT_DESIGN.md)
- [JIT rotation link](./families/JIT_ROTATION_LINK.md)
- [KEEPER_MANIFEST_RUN](./families/KEEPER_MANIFEST_RUN.md)
- [KSM bootstrap](./families/KSM_BOOTSTRAP.md)
- [KSM integration](./families/KSM_INTEGRATION.md)
- [MSP family design](./families/MSP_FAMILY_DESIGN.md)
- [NHI AI agent design](./families/NHI_AI_AGENT_DESIGN.md)
- [NHI governance](./families/NHI_GOVERNANCE.md)
- [Personal/shared report](./families/PERSONAL_SHARED_REPORT.md)
- [RBI readback design](./families/RBI_READBACK_DESIGN.md)
- [Rotation policy](./families/ROTATION_POLICY.md)
- [Teams/roles write design](./families/TEAMS_ROLES_WRITE_DESIGN.md)
- [Vault L1 design](./families/VAULT_L1_DESIGN.md)

MSP-focused operator notes live under [`msp/`](msp/README.md).

### Integrations

Bridges that wrap or extend Keeper Manifest outside direct Commander verbs:

- [AI Integration](./integrations/AI_INTEGRATION.md)
- [Backstage Integration](./integrations/BACKSTAGE_INTEGRATION.md)
- [Cloud JIT federation](./integrations/CLOUD_JIT_FEDERATION.md)
- [Crossplane Integration](./integrations/CROSSPLANE_INTEGRATION.md)
- [CSPM remediation](./integrations/CSPM_REMEDIATION.md)
- [ESO backend design](./integrations/ESO_BACKEND_DESIGN.md)
- [ESO live test](./integrations/ESO_LIVE_TEST.md)
- [GitHub Actions](./integrations/GITHUB_ACTIONS.md)
- [GitOps integration](./integrations/GITOPS_INTEGRATION.md)
- [Integration roadmap](./integrations/INTEGRATION_ROADMAP.md)
- [ITSM approval gate](./integrations/ITSM_APPROVAL_GATE.md)
- [Kubernetes ESO integration](./integrations/K8S_ESO_INTEGRATION.md)
- [Kubernetes operator design](./integrations/K8S_OPERATOR_DESIGN.md)
- [Pipeline ephemeral](./integrations/PIPELINE_EPHEMERAL.md)
- [Pre-commit intercept](./integrations/PRE_COMMIT_INTERCEPT.md)
- [Pulumi provider](./integrations/PULUMI_PROVIDER.md)
- [Secret scanner bridge](./integrations/SECRET_SCANNER_BRIDGE.md)
- [SIEM integration](./integrations/SIEM_INTEGRATION.md)
- [Slack approval gate](./integrations/SLACK_APPROVAL_GATE.md)
- [Sync upstream extractor](./integrations/SYNC_UPSTREAM_EXTRACTOR.md)
- [Terraform integration](./integrations/TERRAFORM_INTEGRATION.md)
- [Ticket gate](./integrations/TICKET_GATE.md)
- [Workflow gate](./integrations/WORKFLOW_GATE.md)
- [Migration from raw keeperCMD](./integrations/migration-from-raw-keepercmd.md)

### MCP

AI / Model Context Protocol surfaces:

- [MCP_SERVER](./mcp/MCP_SERVER.md)
- [MCP_SECRETS_BINDING](./mcp/MCP_SECRETS_BINDING.md)
- [AGENT_KIT](./mcp/AGENT_KIT.md)

### Security & Compliance

**Security**

- [Threat model](./security/threat-model.md)
- [Require output signature](./security/require-output-signature.md)
- [Minisign integration flow](./security/minisign-integration-flow.md)
- [Resource limits audit](./security/resource-limits-audit.md)
- [AI agent threat research](./security/AI_AGENT_THREAT_RESEARCH.md)
- [AI coding agent security](./security/AI_CODING_AGENT_SECURITY.md)
- [AI session policy](./security/AI_SESSION_POLICY.md)
- [AI trust chain](./security/AI_TRUST_CHAIN.md)
- [AI capability tokens](./security/AI_CAPABILITY_TOKENS.md)
- [PQC policy](./security/PQC_POLICY.md)
- [Policy as code](./security/POLICY_AS_CODE.md)
- [Audit chain extension](./security/AUDIT_CHAIN_EXTENSION.md)
- [Architecture gaps](./security/ARCHITECTURE_GAPS.md)
- [SPIFFE binding](./security/SPIFFE_BINDING.md)

**Compliance**

- [Control mapping](./compliance/control-mapping.md)
- [Compliance bundle](./compliance/COMPLIANCE_BUNDLE.md)
- [Continuous evidence](./compliance/CONTINUOUS_EVIDENCE.md)
- [CMMC profile](./compliance/CMMC_PROFILE.md)
- [DORA profile](./compliance/DORA_PROFILE.md)
- [AI Act profile](./compliance/AI_ACT_PROFILE.md)

### Operations

Runbooks for releases, live proofs, telemetry, publishing, and hygiene:

- [Releasing](./operations/RELEASING.md)
- [Live test runbook](./operations/LIVE_TEST_RUNBOOK.md)
- [Testing](./operations/testing.md)
- [Publishing](./operations/publishing.md)
- [Observability](./operations/observability.md)
- [Output contract](./operations/output-contract-runbook.md)
- [File locking](./operations/file-locking.md)
- [Routine verification runbook](./operations/runbooks/01-routine-verification.md)
- [Incident suspect marker](./operations/runbooks/02-incident-suspect-marker.md)
- [Rollback after failed import](./operations/runbooks/03-rollback-after-failed-import.md)

### Reference

Binding contracts and copy-paste assets:

- [Validation stages & exit codes](./reference/VALIDATION_STAGES.md)
- [Examples index](./reference/EXAMPLES.md)
- [MCP config sample](./reference/mcp-config-example.json)
- [Docs scaffold (reference folder)](./reference/SCAFFOLD.md)

### About

Product narrative and outward-facing positioning:

- [Pitch](./about/PITCH.md)
- [Executive summary](./about/PITCH_EXEC_SUMMARY.md)
- [Positioning](./about/POSITIONING.md)
- [Market research](./about/MARKET_RESEARCH.md)
- [Ecosystem roadmap](./about/ECOSYSTEM_ROADMAP.md)

### Architecture & Design

Existing deep-dive subtrees:

- [Architecture overview](architecture/overview.md), [data-flow](architecture/data-flow.md), [audit-chain](architecture/audit-chain.md), [intent-vs-reality](architecture/intent-vs-reality.md)
- Decision records live in [`adr/`](adr/README.md)
- API tier notes live in [`api/stability.md`](api/stability.md)
- Screenshots/canvasses live in [`canvases/`](canvases/SCAFFOLD.md)
- Sanitized transcripts live under [`live-proof/`](live-proof/SCAFFOLD.md)
- Quality bar notes live under [`quality/`](quality/coverage-gap-analysis.md)

### Glossary & site home

- [Glossary](./glossary.md) — terminology.
- [`index.md`](index.md) — MkDocs-material friendly landing narrative.
