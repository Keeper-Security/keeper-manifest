# PAM gateway `mode: create` - control-plane gateway from YAML

**Family schema:** `pam-environment.v1` (gateway objects)  
**Support classification:** fully supported within the PAM lifecycle scope in [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) (“gateway create/edit/remove wiring where Commander exposes `pam gateway new/edit/remove`”).

## What this gives you

Declare `gateways[]` entries with `mode: create` so Keeper Manifest can invoke the Commander `pam gateway new` path for the control-plane object. Installing and running the gateway agent on target infrastructure remains operator-owned; the manifest covers the Keeper-side create wiring and downstream PAM configuration binding - not hands-on OS packages.

## When you'd reach for it

Reach for `mode: create` when onboarding a net-new gateway and you want the same `validate → plan → apply` loop used elsewhere in `pam-environment.v1`. Use `mode: reference_existing` when gateways already exist and you only need configuration and resource baselines.

Document the post-apply agent install in runbooks adjacent to the manifest repo so reviewers see both halves of the story. Without host bootstrap automation, `create` manifests should list explicit operator follow-up tasks in PR descriptions - never imply a single apply provisions OS packages.

## Shape

```yaml
schema: pam-environment.v1
version: "1"
name: acme-pam-baseline

gateways:
  - uid_ref: gw.acme-prod
    name: "ACME Production PAM Gateway"
    mode: create

pam_configurations:
  - uid_ref: cfg.acme-prod
    title: "ACME Production - Core PAM Configuration"
    gateway_uid_ref: gw.acme-prod
    environment: local
    options:
      connections: "on"
      rotation: "on"
      tunneling: "on"
```

## What's supported today

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) lists **PAM lifecycle through `pam-environment.v1`** including **gateway create/edit/remove wiring** where Commander exposes the verbs. [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) rows `pam-environment.v1` with **`apply(commander)` yes**.

Gateway create therefore inherits that supported posture verbatim.

## What's still upstream

Host bootstrap, token exchange ergonomics, and non-interactive agent install contracts remain product/process gaps outside this YAML field. If a future Commander release adds auditable unattended bootstrap, status - not this brief - will record it.

## How it combines

- Requires `pam_configurations[]` rows that bind `gateway_uid_ref` to the declared gateway `uid_ref`.
- Pairs with `resources[]` machines, databases, directories, and remote browsers that reference the configuration.
- Lab verification uses `reference_existing` in [`acme-pam-baseline.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/pam-administrator/acme-pam-baseline.yaml); swap to `create` only in tenants where you intend real control-plane creates.

## Try it

```
keeper-manifest validate examples/use-cases/pam-administrator/acme-pam-baseline.yaml
keeper-manifest --provider mock plan examples/use-cases/pam-administrator/acme-pam-baseline.yaml --json
keeper-manifest --provider mock apply examples/use-cases/pam-administrator/acme-pam-baseline.yaml --dry-run
```

## Where to go next

- **Persona walkthrough:** [`docs/use-cases/pam-administrator.md`](../use-cases/pam-administrator.md)
- **Example folder:** [`examples/use-cases/pam-administrator/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/pam-administrator/)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md#supported)

## Design notes

Gateway records remain high sensitivity: failed creates can leave partial state. Capture Commander stderr in tickets and rerun `plan` after manual cleanup. Pair with online `validate` when feasible so stage 4 confirms the gateway exists before resources attach.

`mode: create` manifests should cite the hosting team responsible for agent install in the same change ticket - declarative create never implies hands-on labor happened.

Historic options contrasted “SDK-owned provisioning” vs “operator-scaffolded reference_existing”. Current posture: **control-plane create is wired** through in-process `PAMCreateGatewayCommand` while **agent install stays manual**. Hybrid token/bootstrap flows remain deferred until a supportable, non-interactive contract exists. Treat `reference_existing` as the low-risk default for brownfields; `create` for greenfields where operators accept post-apply host work.

Smoke-test gateway DNS/TLS prerequisites before apply when vendors require external callbacks - manifests cannot encode network allowlists outside PAM resource fields.

Tag gateway PRs with infra dependencies (“firewall ticket #123”) so rollback plans include network reversions, not only Commander deletes.

Reference architecture diagrams belong outside this repo - link to them instead of duplicating network topology in YAML comments.
