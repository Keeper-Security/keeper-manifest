# Where Keeper Manifest enhances Keeper

For each capability, this doc records:

- the gap (what Keeper customers cannot do today with the native product),
- Keeper Manifest's surface that fills it,
- the maturity (`live` / `mock+commander` / `preview-gated` / `schema-only`),
- whether closing the gap requires Keeper backend work or is a pure UX/contract layer.

For overlap analysis (where Keeper-native integrations exist), see [`overlap-and-orthogonal.md`](overlap-and-orthogonal.md). Per-family status is canonical in [`docs/CAPABILITY_STATUS.md`](../docs/capabilities/CAPABILITY_STATUS.md).

## TL;DR

Seventeen capability gaps mapped here across four headings: **contract layer** (declarative manifest, exit codes, ownership markers, structured diff, capability-conflict reporting, offline JSON Schema, apply checkpoints, report leak-check exits), **ecosystem reach** (GitOps, Crossplane, Pulumi, Kubernetes operator, ESO YAML rendering, MCP server for manifest operations), **operational tooling** (drift-watch, discovery-to-manifest, personal-to-shared promotion report), and **preview / upstream-blocked surfaces** (NHI / AI-agent governance, Cedar policy live engine, Enterprise structural writes). At 0.1.0, roughly eleven of those gaps ship with substantive Commander-backed or CI-grade behaviour; the rest are schema-only or wait on upstream Commander capability. Backstage plugin work was removed from the v0.1.0 review surface.

## Category 1 - Declarative contract layer

These are pure UX and contract additions. They wrap existing Commander hooks and require no Keeper backend changes for the contract semantics. Apply breadth still tracks whatever Commander verbs exist per family ([`docs/COMMANDER.md`](../docs/capabilities/COMMANDER.md), [`docs/COMMANDER_COVERAGE.md`](../docs/capabilities/COMMANDER_COVERAGE.md)).

### 1.1 Declarative manifest contract (YAML/JSON → idempotent plan/apply)

**Gap:** Commander is an imperative automation surface. Operators script discrete `keeper` verbs for gateways, vault records, rotations, MSP companies, SCIM payloads, and KSM apps; there is no first-party declarative envelope that merges desired state, ownership, and deterministic replays across those domains in one artifact.

**Keeper Manifest fix:** Each modeled manifest family participates in `keeper-manifest validate → plan → apply` (and companion `diff` / `import`) with deterministic ordering and dry-run semantics. [`capability-matrix.md`](capability-matrix.md) reconciles 46 enumerated families.

**Maturity:** Live Commander-backed apply for `pam-environment.v1`, `keeper-vault-sharing.v1`, `keeper-ksm.v1`, `rotation-policy.v1`, `msp-environment.v1`, `keeper-workflow.v1`, `keeper-saas-rotation.v1`. `keeper-vault.v1` is mock+commander; `keeper-enterprise.v1` is validate-heavy with stub apply; `keeper-scim.v1` is push-only. Per-family status: [`docs/CAPABILITY_STATUS.md`](../docs/capabilities/CAPABILITY_STATUS.md).

**Source:** family models under [`keeper_manifest/core/`](../../src/keeper_manifest/core/), [`keeper_manifest/cli/main.py`](../../src/keeper_manifest/cli/main.py) plan/apply dispatch, [`keeper_manifest/providers/commander_cli.py`](../../src/keeper_manifest/providers/commander_cli.py).

### 1.2 Field-level structured diff with redaction

**Gap:** Commander output is overwhelmingly human-readable lists and unstructured text. Automated reviewers cannot ingest consistent before/after field maps with predictable secret handling suitable for ticketing systems or SCM review.

**Keeper Manifest fix:** Family-specific `compute_*_diff` pipelines emit typed `Change` objects (create/update/delete/no-op/conflict) with explicit field-level `before` / `after` maps. Sensitive values stay inside the provider layer; `keeper-manifest diff` and `plan` render through redaction helpers so secrets never populate operator-facing previews.

**Maturity:** Live for `keeper_manifest/core/diff.py` (PAM), `vault_diff.py`, `sharing_diff.py`, and additional diff modules keyed to extended families.

**Source:** [`keeper_manifest/core/diff.py`](../../src/keeper_manifest/core/diff.py), [`keeper_manifest/core/vault_diff.py`](../../src/keeper_manifest/core/vault_diff.py), [`keeper_manifest/core/sharing_diff.py`](../../src/keeper_manifest/core/sharing_diff.py), [`keeper_manifest/core/redact.py`](../../src/keeper_manifest/core/redact.py).

### 1.3 Ownership marker contract

**Gap:** Records mutated ad hoc bear no standardised hint tying them back to declarative manifests. Nothing in Commander enforces cooperative ownership semantics when multiple automation systems touch the same object.

**Keeper Manifest fix:** Mutated vault rows persist encoded markers (manager string, `uid_ref`, versioning metadata) decoded by `decode_marker` / `encode_marker`. Adoption (`keeper-manifest import`) and replanning reconcile unmanaged rows only when markers align, preventing accidental cross-manager fights.

**Maturity:** Live for vault + sharing apply paths exercised by `MockProvider` and the Commander provider.

**Source:** [`keeper_manifest/core/metadata.py`](../../src/keeper_manifest/core/metadata.py); provider apply sections in [`keeper_manifest/providers/commander_cli.py`](../../src/keeper_manifest/providers/commander_cli.py).

### 1.4 Stable exit-code contract for CI (0/1/2/3/4/5)

**Gap:** Typical Commander scripting collapses semantics into success vs failure without machine-parseable distinctions between validation failure, benign diff present, unresolved references, conflicting capabilities, or provider capability limits.

**Keeper Manifest fix:** CLI documents and implements the six-code contract (`validate`, `plan`, `diff`, `apply` share the vocabulary) cited in [`AGENTS.md`](../AGENTS.md) and enumerated per validation stage so CI can gate merges predictably ([`docs/VALIDATION_STAGES.md`](../docs/reference/VALIDATION_STAGES.md)).

**Maturity:** Live across `keeper-manifest` subcommands; regression coverage in [`tests/`](../../src/tests/).

**Source:** [`docs/VALIDATION_STAGES.md`](../docs/reference/VALIDATION_STAGES.md), [`AGENTS.md`](../AGENTS.md), [`keeper_manifest/cli/`](../../src/keeper_manifest/cli/).

### 1.5 Capability-conflict reporting with `next_action`

**Gap:** When an automation attempt hits unsupported Commander verbs, stderr strings vary; there is no standard field telling operators precisely which Commander surface to extend or invoke manually.

**Keeper Manifest fix:** `CapabilityError` carries `next_action`, surfaced on stderr alongside stable exit code 5 so orchestrators can branch remediation.

**Maturity:** Live everywhere planner/provider raises `CapabilityError`; JSON plan exposes capability rows referencing the same remediation copy.

**Source:** [`keeper_manifest/core/errors.py`](../../src/keeper_manifest/core/errors.py), [`keeper_manifest/core/planner.py`](../../src/keeper_manifest/core/planner.py); `upstream-gap` text aggregated in [`docs/CAPABILITY_STATUS.md`](../docs/capabilities/CAPABILITY_STATUS.md).

### 1.6 Cross-tenant export/import

**Gap:** Keeper does not expose a turnkey `pam project export` parity that lifts an entire declarative-ready bundle for Git migration; operators rely on separate JSON gathers and bespoke scripts.

**Keeper Manifest fix:** `keeper-manifest export project.json -o env.yaml` ingests Commander-shaped PAM JSON and emits manifests suitable for `validate / plan / apply` on another tenant; `keeper-manifest import` adopts unmanaged rows by writing ownership markers cooperatively.

**Maturity:** Live for Commander JSON lift + manifest roundtrip patterns; fidelity depends on the shape of the upstream JSON exporters.

**Source:** [`keeper_manifest/cli/main.py`](../../src/keeper_manifest/cli/main.py) `export` path, `from_pam_import_json` helpers in [`keeper_manifest/core/normalize.py`](../../src/keeper_manifest/core/normalize.py), [`README.md`](../README.md).

### 1.7 JSON-Schema package per family for offline validation

**Gap:** Keeper validates payloads server-side inside product flows; there is no customer-available schema bundle that validates proposed manifests wholly offline inside CI runners without invoking live APIs.

**Keeper Manifest fix:** Each family emits packaged JSON Schema (Pydantic-derived) referenced by `keeper-manifest validate` offline lanes; mocks cover schema-only futures.

**Maturity:** Live `validate` for all modeled families; diff/apply may remain `upstream-gap` for schema-only stubs.

**Source:** [`keeper_manifest/core/schema.py`](../../src/keeper_manifest/core/schema.py) (`validate_manifest` entrypoints); [`keeper_manifest/core/manifest.py`](../../src/keeper_manifest/core/manifest.py) loaders; offline regressions under [`tests/`](../../src/tests/).

### 1.8 Apply checkpoints (resume interrupted applies)

**Gap:** Commander invocations alone do not serialize multi-resource apply progress beside shell history; restarting half-finished automation risks duplicate mutations or inconsistent partial state.

**Keeper Manifest fix:** `ApplyCheckpoint` persists JSON progress adjacent to manifests (`manifest.keeper-manifest-checkpoint`). The Commander provider skips resources already persisted and clears the file when batches finish.

**Maturity:** Live for guarded apply paths in [`keeper_manifest/providers/commander_cli.py`](../../src/keeper_manifest/providers/commander_cli.py); [`tests/test_checkpoint.py`](../../src/tests/test_checkpoint.py) covers persistence semantics.

**Source:** [`keeper_manifest/core/checkpoint.py`](../../src/keeper_manifest/core/checkpoint.py); `ApplyCheckpoint` integration in [`keeper_manifest/providers/commander_cli.py`](../../src/keeper_manifest/providers/commander_cli.py); [`docs/INTEGRATION_ROADMAP.md`](../docs/integrations/INTEGRATION_ROADMAP.md).

### 1.9 Bundled reports with leak-check exit (exit 1 on leak)

**Gap:** Commander's native reporting is interactive or scriptable but lacks a uniform leak sentinel suitable for unattended CI.

**Keeper Manifest fix:** `keeper-manifest report` (`password-report`, `compliance-report`, `security-audit-report`, plus auxiliary summaries in [`AGENTS.md`](../AGENTS.md)) optionally fingerprints UIDs, applies redaction envelopes, and exits 1 when leak heuristics trip.

**Maturity:** Live on Commander session prerequisites identical to overlapping native reports (see [`overlap-and-orthogonal.md`](overlap-and-orthogonal.md) §1.5); the deterministic leak-check exit is the difference.

**Source:** [`keeper_manifest/cli/_report/`](../../src/keeper_manifest/cli/_report/) modules; [`AGENTS.md`](../AGENTS.md) `keeper-manifest report` rows.

## Category 2 - Ecosystem reach

Keeper's [public integrations catalog](https://www.keepersecurity.com/integrations.html) documents dozens of SSO, IaC-secret-injection, and collaboration adapters. Nothing on that listing today positions Keeper Manifest-equivalent GitOps convergence, Crossplane composites, Pulumi dynamic providers, or cluster-level operators describing Keeper-managed PAM manifests. The integrations below close those operator gaps outside the catalog footprint. Backstage is removed for v0.1.0.

### 2.1 GitOps (ArgoCD / Flux)

**Gap:** The catalog exposes CI secret-injection plugins (Terraform, Ansible, Helm-style flows) tuned for **reading** secrets - not for continuously reconciling Keeper tenant configuration from declarative YAML under Git revision control with policy hooks native to Flux or Argo CD.

**Keeper Manifest fix:** [`scripts/gitops/sync.sh`](../scripts/gitops/sync.sh) provides a repeatable pattern to diff/apply manifests (ignoring ephemeral lock/checkpoint files) so platform teams wire `keeper-manifest` into GitOps workloads. Sample Argo + Flux manifests sit under [`kubernetes/argocd/`](../integrations/kubernetes/argocd/) and [`kubernetes/flux/`](../integrations/kubernetes/flux/).

**Maturity:** Script-level helper plus design notes in [`docs/GITOPS_INTEGRATION.md`](../docs/integrations/GITOPS_INTEGRATION.md).

**Backend work required:** none for the synchronization pattern; manifests still obey Commander realities.

### 2.2 Developer portal plugin

**Gap:** Keeper's catalog lacks a product-owned developer portal plugin that surfaces Keeper/PAM tenancy as catalog entities or scaffolds Keeper Manifest manifests for service owners.

**Keeper Manifest fix:** Removed for v0.1.0. Revisit only with product ownership and stable report/scaffold JSON contracts.

**Maturity:** Removed from the v0.1.0 review surface.

**Backend work required:** none for scaffolding; manifests still obey Commander prerequisites.

**Source:** Historical references only; no public v0.1.0 docs link to deleted plugin directories.

### 2.3 Crossplane (Kubernetes-native infrastructure composition)

**Gap:** Keeper documents Kubernetes purely as secret injection - not as a Crossplane XRD-driven control plane emitting Keeper Manifest-aligned resources.

**Keeper Manifest fix:** [`crossplane/`](../crossplane/) hosts Crossplane `CompositeResourceDefinition` and `Composition` assets that funnel desired PAM payloads into manifests/appliers.

**Maturity:** In-tree composites align with [`docs/CROSSPLANE_INTEGRATION.md`](../docs/integrations/CROSSPLANE_INTEGRATION.md); readiness depends on customer Crossplane fleets.

**Backend work required:** none at the Crossplane YAML layer beyond Commander fidelity.

### 2.4 Pulumi dynamic provider

**Gap:** Pulumi integrations are absent from Keeper's integrations catalog despite demand for programmable infrastructure stacks co-located with other cloud primitives.

**Keeper Manifest fix:** [`pulumi/`](../pulumi/) exposes a `keeper_pam` dynamic provider plus examples aligning Pulumi semantics with manifests.

**Maturity:** Reference implementation; manifests still constrained by Commander verbs.

**Backend work required:** none inside Pulumi bridging.

**Source:** [`pulumi/`](../pulumi/), [`docs/PULUMI_PROVIDER.md`](../docs/integrations/PULUMI_PROVIDER.md).

### 2.5 Kubernetes operator with CRDs

**Gap:** Keeper's advertised Kubernetes posture is limited to **injecting secrets into workloads**; there is no cluster-resident reconcile loop authoring PAM manifests from CRDs.

**Keeper Manifest fix:** [`kubernetes/operator/`](../integrations/kubernetes/operator/) prototypes a kopf-powered operator reconciling Keeper PAM state from cluster-hosted manifests.

**Maturity:** Reference implementation; design notes in [`docs/K8S_OPERATOR_DESIGN.md`](../docs/integrations/K8S_OPERATOR_DESIGN.md).

**Backend work required:** none for operator scaffolding; manifests still gated by Commander.

### 2.6 K8s External Secrets Operator `ClusterSecretStore` YAML rendering

**Gap:** Keeper supports acting as an ESO backend credential source, yet customers manually author lengthy YAML bridging cluster identities to Keeper - there is no productised templating exporting typed `ClusterSecretStore` / `ExternalSecret` payloads from tenant metadata.

**Keeper Manifest fix:** [`keeper_manifest/integrations/k8s/eso.py`](../../src/keeper_manifest/integrations/k8s/eso.py) emits typed YAML grounded in `keeper-k8s-eso.v1` models for Git review.

**Maturity:** Schema-heavy / render-focused lane; aligns with [`docs/K8S_ESO_INTEGRATION.md`](../docs/integrations/K8S_ESO_INTEGRATION.md).

**Backend work required:** none for YAML synthesis; rotations still obey upstream capabilities.

**Source:** [`keeper_manifest/integrations/k8s/eso.py`](../../src/keeper_manifest/integrations/k8s/eso.py), [`tests/test_eso_bridge.py`](../../src/tests/test_eso_bridge.py).

### 2.7 MCP server (`keeper-manifest mcp serve`)

**Gap:** Keeper publishes Anthropic MCP tooling for pulling secrets (catalog AI section) - not MCP tools that `plan` / `apply` Keeper tenant manifests inside agent loops.

**Keeper Manifest fix:** `keeper-manifest mcp serve` (preview) publishes manifest operations consumed by MCP clients per [`docs/MCP_SERVER.md`](../docs/mcp/MCP_SERVER.md). Sibling distribution lives at [`keeper-manifest-mcp-server/`](../src/keeper-manifest-mcp-server/).

**Maturity:** Preview CLI; guarded operations still routed through Commander.

**Backend work required:** none for the MCP transport.

## Category 3 - Operational tooling

### 3.1 Drift detection daemon (`keeper-manifest drift-watch`)

**Gap:** Native Keeper alerting focuses on breaches, vault usage analytics, SIEM egress - not a long-running sentinel that compares live PAM JSON snapshots to checked-in manifests and raises operator alerts inside automation fabrics.

**Keeper Manifest fix:** `keeper-manifest drift-watch` loop (preview, gated by `KEEPER_MANIFEST_PREVIEW=drift-watch`) embodies the daemon described in [`docs/DRIFT_WATCH.md`](../docs/families/DRIFT_WATCH.md). Sibling distribution at [`keeper-manifest-drift-watch/`](../src/keeper-manifest-drift-watch/).

**Maturity:** Preview CLI ([`keeper_manifest/cli/cmd_drift_watch.py`](../../src/keeper_manifest/cli/cmd_drift_watch.py)).

**Backend work required:** none for watcher scaffolding; fidelity depends on observable tenant exports.

### 3.2 Discovery + skeleton manifest emit (`keeper-manifest discover`)

**Gap:** Commander excels at fetching individual artifacts but lacks a turnkey "inventory unmanaged PAM resources under this export and draft adoptable stubs" command aligned with declarative manifests.

**Keeper Manifest fix:** `keeper-manifest discover` ingests Commander-shaped PAM JSON (mock path requires `--input`; Commander workflows depend on exporter availability) and emits annotated skeleton YAML bridging into `keeper-manifest import`.

**Maturity:** Live CLI subject to importer constraints (`CapabilityError` when providers cannot supply JSON).

**Backend work required:** none for YAML synthesis; exporters remain operator responsibility until native export verbs land.

**Source:** [`keeper_manifest/cli/discover.py`](../../src/keeper_manifest/cli/discover.py), [`keeper_manifest/cli/cmd_discover.py`](../../src/keeper_manifest/cli/cmd_discover.py).

### 3.3 Personal-to-shared promotion report (`keeper-manifest report personal-shared-candidates`)

**Gap:** Keeper provides no native report that cross-references vault ownership, audit-access history, and rotation-policy coverage to identify personal-vault records that are effectively being used as shared secrets. Admins manually correlate audit logs, vault snapshots, and rotation configs to find records that should be promoted to shared folders before their owner departs.

**Keeper Manifest fix:** `keeper-manifest report personal-shared-candidates` scores every personal-vault record across four signals - multi-user audit access, shared-asset naming patterns, personal-root placement, and unprotected rotation-policy target - and surfaces those with a combined score ≥ 2.0 as promotion candidates. Output modes: Rich table (default), `--json` for CI pipelines, `--csv` for spreadsheet handoff. Detection logic ([`keeper_manifest/core/personal_shared_analyzer.py`](../../src/keeper_manifest/core/personal_shared_analyzer.py)) is a pure function with no Commander dependency, so it is fully unit-testable and reusable by other tooling.

**Maturity:** Live CLI - requires Commander credentials for `get-audit-report`, `list-records`, and `shared-folder-list`. Read-only: no records are modified.

**Backend work required:** none - detection uses existing Commander read surfaces.

**Source:** [`keeper_manifest/core/personal_shared_analyzer.py`](../../src/keeper_manifest/core/personal_shared_analyzer.py), [`keeper_manifest/cli/_report/personal_shared.py`](../../src/keeper_manifest/cli/_report/personal_shared.py), [`docs/PERSONAL_SHARED_REPORT.md`](../docs/families/PERSONAL_SHARED_REPORT.md), [`examples/reports/personal-shared-sample-output.json`](../examples/reports/personal-shared-sample-output.json).

## Category 4 - Preview / upstream-blocked surfaces

Families below carry typed models today, sometimes with preview-gated stubs, but authoritative writes hinge on verbs or backend features not yet universally available via Commander (Cedar GA, Enterprise structural writers, AI/NHI platform APIs). `keeper-workflow.v1` and `keeper-saas-rotation.v1` graduated to **supported** - see Category 1 above; they remain in this category historically because the gap they address (declarative workflow + SaaS rotation models) is itself orthogonal to anything on Keeper's catalog.

### 4.1 Workflow declarative model (`keeper-workflow.v1`)

**Gap:** Keeper Jira integrations cover human ticketing rather than programmable workflow definitions surfaced as MCP/CLI-stable resources ([`overlap-and-orthogonal.md`](overlap-and-orthogonal.md) contrasts these layers).

**Keeper Manifest fix:** [`keeper_manifest/core/models_workflow.py`](../../src/keeper_manifest/core/models_workflow.py) encodes approvals, linkage metadata, and Commander hooks (`pam workflow create / update / delete`) wired via `build_pam_workflow_apply_argvs`.

**Maturity:** Supported. Commander 17.2.14+ / 18.0.0 required. Test coverage in [`tests/test_pam_workflow_settings.py`](../../src/tests/test_pam_workflow_settings.py) and [`tests/test_workflow_saas_models.py`](../../src/tests/test_workflow_saas_models.py).

**Backend work required:** None for the current apply path.

### 4.2 SaaS rotation declarative model (`keeper-saas-rotation.v1`)

**Gap:** Catalog covers select SaaS rotation partnerships; Keeper Manifest expresses broader SaaS rotation config as manifest rows ahead of generalised Commander surfaces.

**Keeper Manifest fix:** [`keeper_manifest/core/models_saas_rotation.py`](../../src/keeper_manifest/core/models_saas_rotation.py) encodes SaaS rotation config; the provider wires `pam saas config / set / update` Commander verbs.

**Maturity:** Supported. Commander 18.0.0 required. Test coverage in [`tests/test_saas_rotation_apply.py`](../../src/tests/test_saas_rotation_apply.py) and [`tests/test_pam_user_saas_plugins.py`](../../src/tests/test_pam_user_saas_plugins.py).

**Backend work required:** Commander SaaS verbs + SaaS entitlement alignment.

### 4.3 NHI / AI-agent governance + runtime broker (`keeper-manifest run`)

**Gap:** Keeper's integrations catalog emphasises human identities - not machine-identity lifecycle expressed as declarative manifests tied to PAM telemetry. The manifest substrate alone left a "last mile" gap: no CLI verb that resolves an `ai-token.v1` manifest into a process-scoped credential and executes a child process with it.

**Keeper Manifest fix:** [`keeper_manifest/core/models_nhi.py`](../../src/keeper_manifest/core/models_nhi.py), [`keeper_manifest/core/models_ai_agent.py`](../../src/keeper_manifest/core/models_ai_agent.py) scaffold governance graphs documented in [`docs/NHI_AI_AGENT_DESIGN.md`](../docs/families/NHI_AI_AGENT_DESIGN.md). Runtime broker: [`keeper_manifest/core/agent_broker.py`](../../src/keeper_manifest/core/agent_broker.py) + [`keeper_manifest/cli/_run/`](../../src/keeper_manifest/cli/_run/) implement `keeper-manifest run --identity <id> -- <command>`, resolving the `ai-token.v1` manifest into a short-lived scoped credential, writing a pre-exec audit record, and using `os.execvpe` for clean PID + signal handling. See [`docs/KEEPER_MANIFEST_RUN.md`](../docs/families/KEEPER_MANIFEST_RUN.md).

**Maturity:** `keeper-manifest run` is live; NHI / AI-agent governance models surface `CapabilityError` for verbs that wait on Keeper NHI PAM identity GA.

**Backend work required:** Keeper NHI PAM identity GA + Commander coverage for full scoped KSM client issuance.

### 4.4 Cedar policy engine

**Gap:** Operator policy workloads increasingly expect Cedar or Rego interoperability; Keeper Commander does not yet GA Cedar authoring surfaces consumers can rely upon.

**Keeper Manifest fix:** [`docs/POLICY_AS_CODE.md`](../docs/security/POLICY_AS_CODE.md) documents policy-as-code expectations; [`docs/INTEGRATION_ROADMAP.md`](../docs/integrations/INTEGRATION_ROADMAP.md) tracks OPA integrations already shipping while Cedar remains blocked.

**Maturity:** OPA/Rego validations live alongside `--policy` integration phases; Cedar apply path is upstream-blocked.

**Backend work required:** Cedar GA pathway inside Keeper / Commander.

### 4.5 Enterprise structural write (teams / users / roles)

**Gap:** Keeper Enterprise administration today flows through consoles and MCP/API slices not yet uniformly exposed as deterministic Commander writes for automation parity.

**Keeper Manifest fix:** [`keeper_manifest/core/models_enterprise.py`](../../src/keeper_manifest/core/models_enterprise.py) declares desired teams, users, and roles and emits stub applies that raise `CapabilityError` until Enterprise writer commands analogous to stubs named `EnterpriseTeamCommand`, `enterprise-user-management`, and `enterprise-role-management` stabilise inside Commander. See [`docs/COMMANDER_COVERAGE.md`](../docs/capabilities/COMMANDER_COVERAGE.md) and [`docs/ENTERPRISE_WRITE_DESIGN.md`](../docs/families/ENTERPRISE_WRITE_DESIGN.md) for parity notes.

**Maturity:** Validate + discover-heavy lanes with stub applies; tracked in [`docs/CAPABILITY_STATUS.md`](../docs/capabilities/CAPABILITY_STATUS.md).

**Backend work required:** Commander Enterprise write parity.

## Closing notes

Closing the **contract-layer** gaps is the tactical win if Keeper adopts Keeper Manifest terminology internally: deterministic CI exits, manifests, checkpoints, markers, structured diffs, and leak-tested reports materially reduce implementation time for MSP and platform tenants without altering vault backends - when Commander hooks already exist. GitOps scaffolding, the Kubernetes operator, MCP manifest server, Cedar GA alignment, and Crossplane composites represent the **strategic positioning** layers Keeper Manifest preserves even as upstream surfaces mature - they meet automation fabrics that Keeper's integrations catalog does not list today. External messaging belongs in [`positioning-pitch.md`](positioning-pitch.md).
