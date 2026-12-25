---
description: Export a whole existing tenant to manifests, review it, and bring it under management.
---

# Adopt an Existing Tenant

You do not have to start over. Export what you already have, review it in Git, then import it.

```
export --tenant   →   review   →   import            →   plan
(live → YAML)         (in Git)     (record ownership)    (should be clean)
```

- **Export** only reads. It never changes the tenant and never writes secret values.
- **Import** only records that a manifest owns an object. It does not change the object, its fields, or who can see it.
- Changes start with the first `apply`.

## What is covered

| What you have | Manifest family | Export | Import |
| --- | --- | :---: | :---: |
| Records in your vault | `keeper-vault.v1` | Yes | Yes |
| PAM machines, databases, directories, browsers, and users | `pam-environment.v1` | Yes | Yes |
| Folders, shared folders, and shares | `keeper-vault-sharing.v1` | Yes | Yes |
| KSM applications and what they can read | `keeper-ksm.v1` | Yes | Yes |
| Nodes, roles, teams, and users | `keeper-enterprise.v1` | Yes | Yes |
| Managed companies | `msp-environment.v1` | Yes | Yes |
| Policies, workflows, and other settings families | See [Capability status](../capabilities/CAPABILITY_STATUS.md) | No | Check only |

"Check only" means the family keeps no ownership marker. `import` reports which rows match a live object and writes nothing. Use `plan` and `apply` as usual.

An export covers what the signed-in account can see. To capture another account's records or a managed company's own vault, export again while signed in there.

## Before you start

- Sign in with Commander and turn on [persistent login](../start/LOGIN.md). Exporting the enterprise or managed companies needs an admin account.
- Create a **private folder** for ownership notes, and do not share it. Folders and shares have no fields of their own, so Keeper Manifest records their ownership in small notes there.
- Try the flow in a test tenant first.

## Step 1: export the tenant

```bash
keeper-manifest --provider commander export --tenant -o tenant/
```

The folder must be new or empty. You get one file for each area, one file for each top-level folder of records, and `export-index.yaml`.

Export part of the tenant with `--family`, which you can repeat:

```bash
keeper-manifest --provider commander export --tenant --family msp-environment.v1 -o companies/
```

## Step 2: review

Open `export-index.yaml` first. `manifests` lists the files, and `not_exported` lists everything that was left out or needs a look, with the reason. Common reasons:

- Another account owns the object.
- Another manifest already manages it.
- Two objects have the same title, so they cannot be told apart safely.
- A PAM record is not in a folder. Move it into one and export again.
- It is a PAM configuration. Other manifests refer to those by UID.

Then check the manifests:

- **Secrets** are listed by name with no value. The live value stays as it is until you give the manifest a new one.
- **Notes** are left out, because people keep secrets in them. Add them with `--include-notes`, then read them before you commit.
- **Names, email addresses, and UIDs** are in the files. Use a private repository.
- **Keep the file names.** For records and KSM applications, the file name is the owner's name. Renaming a file after import makes it look like a different manifest.

```bash
keeper-manifest validate tenant/msp.yaml
```

## Step 3: import

Preview first. Nothing is written with `--dry-run`.

```bash
keeper-manifest --provider commander --folder-uid PRIVATE_FOLDER_UID import tenant/ --dry-run
keeper-manifest --provider commander --folder-uid PRIVATE_FOLDER_UID import tenant/
```

`import` handles the files in the right order and asks before it writes each one. Add `--auto-approve` for automation. `--folder-uid` is where the notes for folders and shares go. Each record file already knows its own folder.

If any object in a file has a conflict, such as being owned by another manifest, nothing in that file is claimed. The other files continue, and the command ends with a non-zero exit code.

You can also import one file at a time. For a file of records, pass the `folder_uid` shown in `export-index.yaml`:

```bash
keeper-manifest --provider commander import tenant/msp.yaml --dry-run
keeper-manifest --provider commander --folder-uid FOLDER_UID import tenant/vault-example.yaml --dry-run
```

Use `/` as the folder UID for records that are not in any folder.

## Step 4: confirm with a plan

```bash
keeper-manifest --provider commander plan tenant/msp.yaml
keeper-manifest --provider commander --folder-uid FOLDER_UID plan tenant/vault-example.yaml
```

A clean plan means the manifest matches the tenant. If a plan shows changes, compare them with `not_exported` before you apply. From here, use the normal loop: edit, `plan`, `apply`.

> Once an object is imported, removing it from the manifest and running `apply --allow-delete` deletes it. Without `--allow-delete`, nothing is deleted.

## Where ownership is stored

| Family | Where |
| --- | --- |
| Records and PAM | A custom field on the record |
| Folders and shares | Notes in the private folder you pass with `--folder-uid` |
| KSM applications, enterprise, and managed companies | Notes in the signed-in account's vault |

Use the same account for `import`, `plan`, and `apply`. Another account cannot see the private notes, so it treats those objects as unmanaged. Do not edit or delete the notes.

## Start from a PAM project file

If you only have a PAM project exported by Commander, convert that file instead. This also works offline.

```bash
keeper pam project export --output project.json
keeper-manifest export project.json -o manifests/prod-pam.yaml
keeper-manifest --provider commander import manifests/prod-pam.yaml --dry-run
```

- Credentials become `generate: true`. Review them before you apply.
- `--split-sealed` also writes a seed file with the real values. Use it once, then delete it. Never commit it.
- `discover` turns the same JSON into starter manifests for PAM resources that nothing manages yet:

```bash
keeper-manifest --provider mock discover --input project.json --output manifests/unmanaged-stubs.yaml
```

`adopt` is a different command. It takes in the run folder of an external migration tool.

## See also

- [Snapshot an existing tenant](../start/snapshot-existing-tenant.md)
- [CLI reference](../reference/CLI_REFERENCE.md)
- [Migrate secrets out of code](../start/MIGRATION.md)
