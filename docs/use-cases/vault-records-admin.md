# Vault / Records Administrator - folders, ACLs, and sharing graphs


## Current operating surface

`keeper-vault.v1` and `keeper-vault-sharing.v1` validate, plan, and apply under Commander (`apply(commander)` = yes) in [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md). **Edge cases**: certain live comparisons remain best-effort when Commander returns lossy payloads (called out broadly in onboarding - treat diffs cautiously).

## Snapshot your existing tenant

Copy [`examples/use-cases/vault-records-admin/acme-vault-sharing.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/vault-records-admin/acme-vault-sharing.yaml) with [`acme-vault-records.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/vault-records-admin/acme-vault-records.yaml) for a matched ACME folder + record graph (evidence under [`evidence/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/vault-records-admin/evidence/)). You can still pair with the older templates (`examples/templates/vault-records-basic.yaml`, `examples/vault/keeper-vault-sharing.yaml`) when comparing layout styles.

Vault payloads are distinct from Commander-shaped PAM JSON. Converge live reality through iterative `keeper-manifest import --dry-run` adoption plus read-only reports:

```
python3 -P -m keeper_manifest.cli report vault-health --sanitize-uids
python3 -P -m keeper_manifest.cli report personal-shared-candidates --min-score 2.5
```

Staging import for net-new sharing graphs:

```
python3 -P -m keeper_manifest.cli import manifests/vault-sharing.yaml --dry-run
python3 -P -m keeper_manifest.cli import manifests/vault-sharing.yaml
```

Only add `--plan plan.json --expected-plan-sha256 <plan_sha256> --auto-approve` when CAB policy requires non-interactive pipelines.

For PAM-adjacent assets, still export PAM JSON and lift with `keeper-manifest export pam-project.json -o pam/baseline.yaml` so rotation metadata lines up with vault rows.

## A first apply

Pin an owned folder UID before live vault discovery or apply (raw 22-char folder UIDs use `--folder-uid` / `KEEPER_DECLARATIVE_FOLDER`; manifest-level `folder_ref` values are strictly `keeper-vault-sharing:folders:<uid_ref>` pointing at a declared sharing folder).

```
export KEEPER_DECLARATIVE_FOLDER="<22-char-folder-uid>"
keeper-manifest --provider commander validate vault/records.yaml
keeper-manifest --provider commander plan vault/records.yaml --json
keeper-manifest --provider commander apply vault/records.yaml --dry-run
keeper-manifest --provider commander plan --json --out plan.json vault/records.yaml
keeper-manifest --provider commander apply --folder-uid "$KEEPER_DECLARATIVE_FOLDER" --plan plan.json --expected-plan-sha256 <plan_sha256> --auto-approve vault/records.yaml
```

Sharing manifests follow the same sequence when mutating `keeper-vault-sharing.v1`.

## Combining families

**Vault + rotation policy.** Reference stable `uid_ref` values for database rows both in `keeper-vault.v1` (secret material) and `rotation-policy.v1` (schedule + notification intent) so operators know which Keeper record fronts which PAM resource.

Minimal sharing-plane reminder (paired folder + ACL rows typically live in a dedicated manifest):

```
schema: keeper-vault-sharing.v1
shared_folders:
  - uid_ref: sf.devsecops.credentials
    name: DevSecOps - Automation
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
