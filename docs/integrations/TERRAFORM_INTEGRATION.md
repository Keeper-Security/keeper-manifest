# Terraform and OpenTofu - infra plus Keeper intent side by side

**Integration target:** Terraform / OpenTofu (registry Keeper provider or in-repo scaffolding under `integrations/terraform/`)  
**Support classification:** `keeper-terraform.v1` shells out to **`terraform` CLI** - **not Commander-backed**. Core PAM/Vault manifests remain Commander-backed independently. [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) (**Not planned**) documents this split.

## What this gives you

Use Terraform/OpenTofu for cloud infrastructure primitives (and, where teams standardize on HCL, `Keeper-Security/secretsmanager` or `Keeper-Security/commander`), and use Keeper Manifest for full-platform Keeper tenant governance, starting with **Enterprise Password Manager** (`keeper-enterprise.v1`, `keeper-policy.v1`, `keeper-vault.v1`, `keeper-vault-sharing.v1`) and extending to `keeper-ksm.v1`, `pam-environment.v1`, `keeper-epm.v1`, and `msp-environment.v1` with clear ownership markers. See [Terraform providers and Keeper Manifest](../about/TERRAFORM_INTEROP.md) for the full architectural comparison.

`keeper-terraform.v1` documents directional mappings (`tf_source`, `keeper_manifest_source`, or `bidirectional`) while delegating execution to Terraform's **`plan`/`apply`**.

Planning or applying an initialized Terraform workspace executes its provider
plugins and other workspace code. `keeper-manifest plan`, `apply`, `diff`, and
`ci-check` therefore refuse to invoke Terraform unless
`--allow-terraform-execution` is supplied; the Python shim functions
`shim.plan()`, `shim.apply()`, and `shim.diff()` require keyword-only
`allow_terraform_execution=True`, and the `TerraformProvider` API requires
`allow_execution=True`. `drift-watch` and the MCP `plan` tool intentionally
invoke `plan` without this flag so automated checks stay safe and refuse
initialized workspaces. Use these opt-ins only for a workspace whose code you
trust. Without them, planning stays offline.

Flows are **intent out** toward Terraform artifacts (generated HCL) without Keeper Manifest rewriting Terraform state.

## When you'd reach for it

See [Which Tool When](WHICH_TOOL_WHEN.md) if you are still choosing.

Reach for pairing when infra facts (VPC IDs, DNS names, autoscaling identifiers) originate in Terraform but governance over Keeper-hosted Password Manager vaults, shared folders, role enforcements, KSM apps, and PAM resources belongs in Keeper Manifest YAML under Git review.

Treat overlapping ownership - the same Keeper record UID manipulated from both stores - as an operational defect; converge on exactly one authoritative writer before applies.

## Shape

Declarative boundaries (validated against `keeper-terraform.v1.schema.json`):

```yaml
schema: keeper-terraform.v1
resource_mappings:
  - keeper_manifest_family: keeper-vault.v1
    tf_resource_type: secretsmanager_login
    direction: keeper_manifest_source
  - keeper_manifest_family: keeper-enterprise.v1
    tf_resource_type: keeper_role
    direction: keeper_manifest_source
  - keeper_manifest_family: pam-environment.v1
    tf_resource_type: secretsmanager_pam_machine
    direction: tf_source
```

Operational hand-off:

```bash
terraform -chdir=integrations/terraform/examples/acme-lab output -json > /tmp/acme.tfoutputs.json
# Values feed YAML via your templating; then:
keeper-manifest validate integrations/terraform/examples/acme-lab/manifest.yaml
keeper-manifest --provider commander plan integrations/terraform/examples/acme-lab/manifest.yaml --json
```

## What's supported today

- Module scaffolds, examples, and bridges under [`integrations/terraform/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/integrations/terraform/) (see [`integrations/terraform/README.md`](https://github.com/Keeper-Security/keeper-manifest/blob/main/integrations/terraform/README.md)).
- Official registry provider documentation for Keeper's Terraform offerings, including [`Keeper-Security/terraform-provider-commander`](https://github.com/Keeper-Security/terraform-provider-commander) (Service Mode REST API) and [`Keeper-Security/terraform-provider-secretsmanager`](https://github.com/Keeper-Security/terraform-provider-secretsmanager).
- `keeper-terraform.v1` mapping manifest validation + codegen path that feeds Terraform workspaces after operator review (**matrix marks `partial`/`warning` interplay**).

## What's still upstream

Declarative `apply(commander)` does **not** exist for `keeper-terraform.v1`; Terraform/OpenTofu remain the reconciliation engine behind generated files. Keeper Manifest **never** substitutes Terraform drift detection (`terraform plan`) for Keeper drift (`keeper-manifest plan`).

## How it combines

- Feed non-secret `terraform output` values into manifests as hostnames, tags, attachment metadata (`pam-environment` anchors like `gw.acme.prod`).
- Compose with **GitOps** (`GITOPS_INTEGRATION.md`) so Terraform stacks and Keeper Manifest directories share review cadences but separate apply jobs.
- Cross-check families using [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) before promising automation parity.

## Try it

```bash
keeper-manifest validate examples/terraform/acme-terraform.yaml
terraform -chdir=integrations/terraform/examples/acme-lab plan
keeper-manifest --provider mock plan integrations/terraform/examples/acme-lab/manifest.yaml --json | jq '.summary'
```

## Where to go next

- **Persona walkthrough:** [`docs/use-cases/pam-administrator.md`](../use-cases/pam-administrator.md), [`docs/use-cases/msp-administrator.md`](../use-cases/msp-administrator.md)
- **Related family briefs:** [`docs/families/`](../families/) for each Keeper-side family Terraform must not mutate
- **Capability tour:** [`TOUR.md`](../capabilities/TOUR.md#plug-keeper-into-your-existing-toolchain)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md)

## Design notes

Migration recipe when Terraform owns Keeper objects: **`terraform state list` → `terraform state rm`** only post-stakeholder sign-off → adopt manifests via `keeper-manifest import` / marker flows → converge with **`plan`/`apply`**. Never mix marker ownership concurrently. Outputs handed to Keeper Manifest YAML omit secret payloads; prefer vault references or KSM references. Maintain architecture diagrams aligning pipeline stages (`terraform apply` precedes deterministic manifest hydration) where ordering affects availability of machine registration data.
