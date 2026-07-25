# Keeper Manifest Executive Summary

Keeper Manifest turns Keeper tenant configuration into reviewable manifests. Operators can validate desired state, inspect a redacted plan, and apply approved changes through Keeper Commander with stable exit codes for CI.

| Problem | Keeper Manifest answer | Why it matters |
|---|---|---|
| PAM and vault changes are hard to review before mutation. | `validate`, `plan`, `diff`, and `apply` use one manifest contract. | Teams can review tenant changes like code. |
| Automation scripts are inconsistent. | JSON payloads/envelopes and exit codes make behavior predictable. | CI/CD can gate changes safely. |
| Platform teams need GitOps surfaces. | GitHub Actions, Terraform, Pulumi, Crossplane, Kubernetes, and drift-watch assets wrap the CLI. Backstage is removed for v0.1.0. | Keeper configuration can join existing platform workflows. |
| AI agents need constrained access. | MCP is read/propose by default; `keeper-manifest run` scopes child credentials. Aligns with Keeper FEAT [MCP and AI Governance](https://keeper.atlassian.net/wiki/spaces/FEAT/pages/5000888541) (ARAM telemetry fields; complementary to Desktop MCP AI-388). See [`MCP_POSITIONING.md`](./MCP_POSITIONING.md). | Agents can inspect and propose without unrestricted tenant mutation. |
| Compliance evidence is scattered. | Export, report, audit, and verify commands produce sanitized evidence envelopes. | Operators get repeatable evidence without exposing secrets. |
| Credentials sneak into committed YAML. | Three-tier model: `generate: true` (Tier 0), sealed seed + `--ack-sealed` gate (Tier 1), `password_ksm_ref` / `value_ksm_ref` / `*_env_ref` resolution at apply time (Tier 2). | Declarative manifests structurally cannot leak values. |
| Legacy codebases have hardcoded secrets. | `keeper-manifest migrate scan / plan / apply / inject-sdk` performs an end-to-end migration to KSM. Dry-run default, `.ksm-backup` on every rewrite, generated vault import uses `generate: true`. | Onboarding a real project becomes a one-afternoon job instead of a multi-quarter security initiative. |
| MCP servers can leak when they touch real data. | Single redaction allow-list in `core/redact.py` mirrored to the MCP server. Ref notations are whitelisted as structurally non-secret; resolved values are masked everywhere else. Every MCP response carries `"redacted": true`. | The AI surface is provably safe to expose alongside operator workflows. |

## Evaluation Boundary

Use [`docs/capabilities/CAPABILITY_MATRIX.md`](../capabilities/CAPABILITY_MATRIX.md) for support status. Do not treat preview-gated or upstream-gap rows as live support commitments.
