# Vault / Records Administrator - folders, ACLs, and sharing graphs


**Who this is for:** administrators who manage shared folders, records, and access.

## Current operating surface

`keeper-vault.v1` and `keeper-vault-sharing.v1` validate, plan, and apply under Commander (`apply(commander)` = yes) in [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md). **Edge cases**: certain live comparisons remain best-effort when Commander returns lossy payloads (called out broadly in onboarding - treat diffs cautiously).

## Snapshot your existing tenant

Copy [`examples/use-cases/vault-records-admin/acme-vault-sharing.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/vault-records-admin/acme-vault-sharing.yaml) with [`acme-vault-records.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/vault-records-admin/acme-vault-records.yaml) for a matched ACME folder + record graph (evidence under [`evidence/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/vault-records-admin/evidence/)). You can still pair with the older templates (`examples/templates/vault-records-basic.yaml`, `examples/vault/keeper-vault-sharing.yaml`) when comparing layout styles.

Export the records, folders, and shares you already have:

```
keeper-manifest --provider commander export --tenant --family keeper-vault.v1 --family keeper-vault-sharing.v1 -o vault-snapshot/
```

Secret values are never written. To manage what you exported, follow [Adopt an existing tenant](../operations/adopt-existing-tenant.md).

Use the read-only reports to see what you have:

```
python3 -P -m keeper_manifest.cli report vault-health --sanitize-uids
python3 -P -m keeper_manifest.cli report personal-shared-candidates --min-score 2.5
```

To manage new folders from Git, write the manifest and review the plan:

```
keeper-manifest --provider commander plan manifests/vault-sharing.yaml
```

For PAM resources, add `--family pam-environment.v1` to the export.

## A first apply

```
keeper-manifest --provider commander validate vault/records.yaml
keeper-manifest --provider commander plan vault/records.yaml --json
keeper-manifest --provider commander apply vault/records.yaml --dry-run
keeper-manifest --provider commander apply vault/records.yaml --auto-approve
```

Sharing manifests follow the same sequence when mutating `keeper-vault-sharing.v1`.

## Combining families

**Vault + rotation policy.** Reference stable `uid_ref` values for database rows both in `keeper-vault.v1` (secret material) and `rotation-policy.v1` (schedule + notification intent) so operators know which Keeper record fronts which PAM resource.

Minimal sharing-plane reminder (paired folder + ACL rows typically live in a dedicated manifest):

```
schema: keeper-vault-sharing.v1
shared_folders:
  - uid_ref: sf.devsecops.credentials
    path: /Shared/DevSecOps
    defaults:
      manage_users: true
```

Vault records (`keeper-vault.v1`) consume `folder_ref` pointers referencing those `uid_ref` handles (`examples/templates/vault-records-basic.yaml`).

**Promotion hygiene.** Combine `personal-shared-candidates` output with manifests to shepherd sensitive personal rows into sanctioned shared folders declaratively (`keeper-vault-sharing.v1`).

**External-role visibility.** For MSP-assisted vaults invoke `keeper-manifest report external-roles --target-mc acme-pam` alongside vault manifests (`--provider commander` on the parent CLI group) before expanding shares.

Snippet pairing folders + login records mirrors [`examples/templates/vault-records-basic.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/templates/vault-records-basic.yaml).

## Where to go next

- [`../families/vault-sharing.md`](../families/vault-sharing.md)
- [`../families/PERSONAL_SHARED_REPORT.md`](../families/PERSONAL_SHARED_REPORT.md)
- [`../../examples/vault/keeper-vault-sharing.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/vault/keeper-vault-sharing.yaml)
- [`../security/POLICY_AS_CODE.md`](../security/POLICY_AS_CODE.md)

## Verification status

[`examples/use-cases/vault-records-admin/evidence/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/vault-records-admin/evidence/)
