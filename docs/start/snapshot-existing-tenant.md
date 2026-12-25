# Snapshot an existing tenant

Turn a live tenant into YAML you can read, search, and compare. A snapshot only reads. It changes nothing in Keeper.

## Take a snapshot

Sign in with Commander, then run:

```bash
keeper-manifest --provider commander export --tenant -o snapshot/
```

The folder holds:

| File | What it contains |
| --- | --- |
| `enterprise.yaml` | Nodes, roles, teams, and users |
| `msp.yaml` | Managed companies, for an MSP |
| `vault-*.yaml` | Records, one file for each top-level folder |
| `pam-*.yaml` | PAM resources and users, one file for each top-level folder |
| `sharing.yaml` | Folders, shared folders, and who has access |
| `ksm.yaml` | KSM applications and what they can read |
| `export-index.yaml` | The list of files, plus everything that was left out and why |

Files with nothing in them are not written. To capture only some areas, add `--family`, for example `--family keeper-ksm.v1`. Repeat it for more.

## What is safe to share

Secret values are never written. Secret fields appear by name only, and record notes are left out unless you add `--include-notes`.

The files still contain names, email addresses, and UIDs. Keep them in a private repository.

## Compare over time

Export again into a new folder and compare the two:

```bash
keeper-manifest --provider commander export --tenant -o snapshot-new/
diff -r snapshot/ snapshot-new/
```

Objects that a manifest already manages are not exported again. They are listed in `export-index.yaml`. Use `keeper-manifest diff` or [drift watch](../operations/drift-watch.md) for those.

## Bring it under management

A snapshot does not claim anything. When you are ready, follow [Adopt an existing tenant](../operations/adopt-existing-tenant.md).

## Practise without a tenant

Use the [sample manifests](../use-cases/README.md) with the mock provider:

```bash
keeper-manifest --provider mock plan examples/use-cases/pam-administrator/acme-pam-baseline.yaml
```

## If you see "does not query Commander directly"

That message comes from `discover`, which only reads a PAM project file. Use `export --tenant` to read a live tenant.
