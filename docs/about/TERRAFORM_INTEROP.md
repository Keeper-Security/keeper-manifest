# Terraform interop

`terraform-provider-commander` (v1.2.x) manages Commander resources via HCL. **keeper-manifest** manages YAML manifests via validate/plan/apply with ownership markers.

- Use Terraform when teams already standardize on TF state for Commander resources.
- Use keeper-manifest when GitOps wants manifest diffs, MCP/agent propose flows, or multi-family bundles in one repo.
- Interop pattern: generate TF from manifest export is **not** GA; today run either tool on disjoint resource sets or adopt manifest for net-new GitOps and keep TF for legacy until migration bridges land.

See `keeper-terraform.v1` family and `docs/integrations/GITOPS_INTEGRATION.md`.
