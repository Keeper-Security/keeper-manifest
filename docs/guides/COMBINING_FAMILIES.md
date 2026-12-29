# Combining Manifest Families

Keeper Manifest runs one `validate`, `plan`, or `apply` against one active Keeper
session and one primary manifest schema per file. When a deployment spans
multiple families (for example vault records plus shared folders, or enterprise
structure plus SCIM), choose between **merging files of the same family** with
`--include` and **keeping one file per family in a directory layout**.

For identity boundaries across MSP and tenant accounts, see
[Authentication Contexts](AUTH_CONTEXTS.md).

## Single-family `--include` vs per-family directory layout

| Approach | When to use | How it behaves |
| --- | --- | --- |
| `--include` (deep-merge) | Splitting **one** manifest family across multiple files (e.g. shared base defaults + environment overlay for `keeper-vault.v1`). | `merge_manifest_documents` runs `dict_merge` in order: nested mappings merge recursively, lists concatenate in order, and later scalar values replace earlier ones. Because `schema:` is a scalar, the last file's `schema:` wins—do **not** use `--include` to combine different manifest families. |
| Per-family directory layout | Combining **multiple** manifest families (e.g. vault + sharing, PAM + KSM, enterprise + SCIM, or a full `export --tenant` snapshot). | Each file declares its own `schema:` and is validated, planned, and applied separately in dependency order. This is the layout emitted by `keeper-manifest --provider commander export --tenant`. |

```bash
# Same-family overlay (both files use schema: keeper-vault.v1)
keeper-manifest validate --include base-vault.yaml --include prod-records.yaml
keeper-manifest plan --provider commander --folder-uid "<22-char-folder-uid>" \
  --include base-vault.yaml --include prod-records.yaml --json --out plan.json
```

## `KEEPER_DECLARATIVE_FOLDER` / `--folder-uid` vs `records[].folder_ref`

These two identifiers serve different layers and are **not** interchangeable:

| Setting | Format | Scope | Where it lives |
| --- | --- | --- | --- |
| `KEEPER_DECLARATIVE_FOLDER` or `--folder-uid` | 22-character Keeper folder UID (e.g. `AbCdEfGhIjKlMnOpQrStUv`) | Pins the **live** owned Keeper folder that `validate --online`, `plan`, `diff`, and `apply` read/write against so Keeper Manifest never selects a live folder by name. Accepted before **or** after `validate`, `plan`, `diff`, and `apply`. | Environment variable or CLI flag |
| `records[].folder_ref` | Cross-family symbolic reference `keeper-vault-sharing:folders:<uid_ref>` | Declares which **manifest-defined** shared folder a vault record belongs to inside the YAML graph (resolved offline and during apply). | Field inside `keeper-vault.v1` record entries |

When running live commands on `keeper-vault.v1` or `keeper-vault-sharing.v1`,
pin the 22-char folder UID with `KEEPER_DECLARATIVE_FOLDER` (or `--folder-uid`),
even when records also specify `folder_ref`.

## Multi-family patterns

### 1. `keeper-vault.v1` + `keeper-vault-sharing.v1`

Define the shared folder and grantee ACLs in `vault-sharing.yaml`, then bind
vault records to that symbolic `uid_ref` via `folder_ref`:

```yaml
# 01-vault-sharing.yaml
schema: keeper-vault-sharing.v1

shared_folders:
  - uid_ref: acme.sf.devops
    path: /Shared/DevOps
    defaults:
      manage_users: false
      manage_records: true
      can_edit: true
      can_share: false

share_folders:
  - kind: grantee
    uid_ref: sf.devops.grant.alice
    shared_folder_uid_ref: keeper-vault-sharing:shared_folders:acme.sf.devops
    grantee:
      kind: user
      user_email: alice@acme.com
    permissions:
      manage_records: true
      manage_users: false
```

```yaml
# 02-vault-records.yaml
schema: keeper-vault.v1

records:
  - uid_ref: rec.acme.svc.terraform
    type: login
    title: "ACME - Terraform automation user"
    folder_ref: keeper-vault-sharing:folders:acme.sf.devops
    fields:
      - type: login
        value: ["svc-terraform@acme.com"]
      - type: password
        generate: true
```

Apply the sharing manifest before the records manifest, using a saved plan for
each file:

```bash
export KEEPER_DECLARATIVE_FOLDER="<22-char-folder-uid>"

keeper-manifest plan --provider commander --json --out sharing.plan.json 01-vault-sharing.yaml
keeper-manifest apply --provider commander --plan sharing.plan.json \
  --expected-plan-sha256 "<sharing-plan-sha256>" 01-vault-sharing.yaml

keeper-manifest plan --provider commander --json --out vault.plan.json 02-vault-records.yaml
keeper-manifest apply --provider commander --plan vault.plan.json \
  --expected-plan-sha256 "<vault-plan-sha256>" 02-vault-records.yaml
```

Complete runnable files live in
[`examples/use-cases/vault-records-admin/`](https://github.com/Keeper-Security/keeper-manifest/tree/main/examples/use-cases/vault-records-admin).

### 2. `pam-environment.v1` + `keeper-ksm.v1`

Keep PAM infrastructure (`gateways`, `pam_configurations`, `resources`) in a
`pam-environment.v1` file and KSM applications, record shares, and tokens in a
`keeper-ksm.v1` file:

```yaml
# 01-pam-baseline.yaml
schema: pam-environment.v1
version: "1"
name: acme-pam-baseline

shared_folders:
  resources:
    uid_ref: sf.acme.resources
    manage_users: true
    manage_records: true
    can_edit: true
    can_share: true

gateways:
  - uid_ref: gw.acme-prod
    name: "ACME Production PAM Gateway"
    mode: reference_existing

pam_configurations:
  - uid_ref: cfg.acme-prod
    environment: local
    title: "ACME Production - Core PAM Configuration"
    gateway_uid_ref: gw.acme-prod
    options:
      connections: "on"
      rotation: "on"
      tunneling: "on"

resources:
  - uid_ref: res.acme.bastion
    type: pamMachine
    title: "acme-bastion-01"
    pam_configuration_uid_ref: cfg.acme-prod
    shared_folder: resources
    host: 10.50.10.10
    port: "22"
    operating_system: Linux
```

```yaml
# 02-ksm-apps.yaml
schema: keeper-ksm.v1

apps:
  - uid_ref: ksm.app.acme-automation
    name: "ACME Platform Automation - KSM App"
    scopes:
      - CONFIGURATION
      - RECORD

record_shares:
  - record_uid_ref: keeper-vault:records:rec.acme.svc.terraform
    app_uid_ref: keeper-ksm:apps:ksm.app.acme-automation
    editable: true
```

Apply `pam-environment.v1` first (and any vault records referenced by
`record_shares`), then apply `keeper-ksm.v1`. See
[`examples/use-cases/pam-administrator/`](https://github.com/Keeper-Security/keeper-manifest/tree/main/examples/use-cases/pam-administrator)
and [`examples/use-cases/ksm-owner/`](https://github.com/Keeper-Security/keeper-manifest/tree/main/examples/use-cases/ksm-owner).

### 3. `keeper-enterprise.v1` + `keeper-scim.v1`

Keep direct enterprise hierarchy (`nodes`, `users`, `roles`, `teams`) separate
from SCIM bridge declarations (`keeper-scim.v1`):

```yaml
# 01-enterprise.yaml
schema: keeper-enterprise.v1

nodes:
  - uid_ref: node.acme.root
    name: ACME Root

roles:
  - uid_ref: role.acme.pam-operator
    name: ACME PAM Operator
    node_uid_ref: keeper-enterprise:nodes:node.acme.root
```

```yaml
# 02-scim.yaml
schema: keeper-scim.v1
name: acme-scim-record-bridge

nodes:
  - uid_ref: node.acme.idp-bridge
    name: "Corporate IdP Bridge"

endpoints:
  - uid_ref: scim.push.acme.record
    node_id: "acme-scim-bridge"
    push_type: all
    source: record
```

See [`examples/use-cases/identity-compliance/`](https://github.com/Keeper-Security/keeper-manifest/tree/main/examples/use-cases/identity-compliance)
for complete manifests.

### 4. Whole-tenant `export --tenant` and `import` directory layout

`keeper-manifest --provider commander export --tenant` writes one YAML file per
family (never emitting secret values) plus an index summarizing exported files
and skipped items (`not_exported`):

```text
tenant-export/
  enterprise.yaml      # schema: keeper-enterprise.v1
  msp.yaml             # schema: msp-environment.v1
  sharing.yaml         # schema: keeper-vault-sharing.v1
  ksm.yaml             # schema: keeper-ksm.v1
  <vault-name>.yaml    # schema: keeper-vault.v1 (per exported folder)
  <pam-name>.yaml      # schema: pam-environment.v1 (records folder_uid in index)
```

Each entry in the export index records `file`, `schema`, `objects`, and
`folder_uid` when scoped to a specific Keeper folder. When adopting an existing
tenant, run `import` per family or against the folder (ownership-only;
Python-only in this release) and review each generated plan before applying:

```bash
keeper-manifest --provider commander export --tenant -o tenant-export/
keeper-manifest --provider commander import --dry-run tenant-export/
```

See [Adopt an Existing Tenant](../operations/adopt-existing-tenant.md) and
[CLI Reference](../reference/CLI_REFERENCE.md) for all flags and exit codes.
