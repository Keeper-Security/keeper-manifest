# Alignment assumptions

Assumptions that Keeper review should validate while evaluating Keeper Manifest. Public claims should cite in-repository support tables (`docs/CAPABILITY_STATUS.md`) or public Keeper documentation. Anything that depends on non-public Keeper plans is marked here as an assumption until the Keeper owner confirms it.

| Area | Assumption | Suggested review owner |
|---|---|---|
| Commander capability | Commander remains the live tenant authority for mutations. | Commander maintainer |
| Integrations catalog | Keeper-native integrations focus on end-user workflows and secret access; Keeper Manifest adds a manifest-driven control plane on the operator side. | Product management |
| AI-agent access | MCP and agent-token flows remain read/propose by default unless an explicit apply boundary is approved. | Security architecture |
| Platform tooling | Crossplane, Pulumi, Terraform, and GitOps assets are complementary wrappers around the CLI contract. Backstage is removed for v0.1.0. | Platform engineering |
| Preview families | Families marked `preview-gated` or `upstream-gap` in `docs/CAPABILITY_STATUS.md` should not be marketed as live apply support. | Product + engineering |
