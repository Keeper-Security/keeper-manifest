# Strategic Positioning

Keeper Manifest gives Keeper customers a manifest-driven control plane for tenant configuration: validate desired state, review the plan, and apply only approved changes through Keeper Commander.

## Position

| Customer problem | Keeper Manifest answer |
|---|---|
| PAM and vault configuration is hard to review before change. | `keeper-manifest plan` emits a structured, redacted delta with stable exit codes. |
| Automation often depends on one-off scripts. | Manifests become the reviewable source of truth. |
| CI/CD systems need machine-readable gates. | Exit codes, JSON payloads/envelopes, and `next_action` fields make policy decisions explicit. |
| AI agents need constrained access. | MCP tools are read/propose by default, and `keeper-manifest run` scopes child-process credentials. |
| Platform teams need GitOps surfaces. | GitHub Actions, Crossplane, Kubernetes, Pulumi, Terraform, and drift-watch assets wrap the same CLI contract. Backstage is removed for v0.1.0. |

## Review Boundary

Do not claim live support beyond the status in [`docs/capabilities/CAPABILITY_MATRIX.md`](../capabilities/CAPABILITY_MATRIX.md). Preview-gated and upstream-gap families are product direction, not live apply commitments.
