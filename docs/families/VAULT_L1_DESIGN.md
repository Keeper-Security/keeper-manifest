# Vault L1 - `login` records in shared folders

**Family schema:** `keeper-vault.v1`  
**Support classification:** fully supported for the scoped L1 slice in [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) (**Vault login L1 through `keeper-vault.v1`:** validate, plan, diff, and apply for login records in the supported provider scope).

## What this gives you

Declare `login` records with typed scalar fields in a shared folder, discover live state via Commander list/get, diff marker-owned rows, and apply create/update/delete with the same guardrails (`--allow-delete`) used in PAM workflows.

## When you'd reach for it

Reach for this when ops want vault record lifecycle in Git next to PAM YAML - starting with **login** rows until additional record kinds graduate with their own live proofs.

Treat vault manifests like infrastructure: every merge should say which shared folder UID (`KEEPER_DECLARATIVE_FOLDER` scope) it targets so stage 4-5 probes do not surprise on-call with missing folders.

## Shape

```yaml
schema: keeper-vault.v1

records:
  - uid_ref: rec.acme.svc.terraform
    type: login
    title: "ACME - Terraform automation user"
    folder_ref: keeper-vault-sharing:folders:acme.sf.devops
    fields:
      - type: login
        label: Login
        value: ["svc-terraform@acme.com"]
      - type: password
        label: Password
        value: ["REPLACE_ME"]
```

## What's supported today

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) vault L1 bullet + [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) `keeper-vault.v1` **`apply(commander)` yes**.

## What's still upstream

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) **Not planned (upstream gap)** lists **`record_types` / custom record definitions** and **`keeper_fill` blocks** - do not claim those writers. Attachments and rich non-login templates remain outside L1 until separate memos say otherwise.

## How it combines

- [`examples/use-cases/vault-records-admin/acme-vault-records.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/vault-records-admin/acme-vault-records.yaml) and [`acme-vault-sharing.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/vault-records-admin/acme-vault-sharing.yaml).
- Folder scope via `KEEPER_DECLARATIVE_FOLDER` / CLI `--folder-uid` (documented in [`VALIDATION_STAGES.md`](../reference/VALIDATION_STAGES.md)).

## Try it

```
keeper-manifest validate examples/use-cases/vault-records-admin/acme-vault-records.yaml
keeper-manifest --provider mock plan examples/use-cases/vault-records-admin/acme-vault-records.yaml --json
keeper-manifest --provider mock apply examples/use-cases/vault-records-admin/acme-vault-records.yaml --dry-run
```

## Where to go next

- **Persona walkthrough:** [`docs/use-cases/vault-records-admin.md`](../use-cases/vault-records-admin.md)
- **Example folder:** [`examples/use-cases/vault-records-admin/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/vault-records-admin/)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md#supported)

## Design notes

<a id="vault-l1-operator-caveats"></a>

**Operator caveats:** `compute_vault_diff` flattens scalar login fields to label maps; duplicate labels or structured values hide drift. Concurrent edits between `validate --online` and `apply` remain possible because Vault has no row lock. Updates require Commander record version 3 and `RecordEditCommand` paths; otherwise the provider raises `CapabilityError` with stderr context. Ownership marker reuses `keeper_declarative_manager` / `keeper-pam-declarative` manager naming for parity with PAM adoption. Multi-folder manifests are outside the current L1 scope until folder-scoped apply expands. See sanitized transcripts under `docs/live-proof/` for the canonical login smoke.

**Implementation footnote:** `VaultManifestV1` currently lacks a top-level `name` key; CLI uses manifest file stem for plan summaries until schema adds optional `name`.

Runbooks should instruct operators to rerun `plan` immediately before `apply` when mobile users or parallel automations can edit the same record - vault lacks row locking, and concurrent edits are called out in [`VALIDATION_STAGES.md`](../reference/VALIDATION_STAGES.md).

Folder scope mistakes manifest as stage 4/5 exits: document `KEEPER_DECLARATIVE_FOLDER` per pipeline so CI does not accidentally discover the wrong vault root.

Mixed record types in one manifest remain risky: until L1.1 extends beyond `login`, keep non-login drafts in separate branches to avoid reviewer confusion.

Promote dry-runs to leadership reviews the same way PAM dry-runs travel: include redacted diff summaries, not raw secrets.

For regulated tenants, attach data-classification tags to each record comment field in ticketing - even when YAML omits them, reviewers need traceability.

Vault merges should require two approvals when `notes` contain incident identifiers - those fields often carry sensitive timelines.
