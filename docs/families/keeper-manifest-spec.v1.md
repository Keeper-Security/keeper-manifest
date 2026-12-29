# `keeper-manifest-spec.v1`

> **Author once. Edit in the Vault browser. Pull back. Re-apply.**
>
> Treat your declarative state itself as a versioned secret in the
> Keeper Vault.

## What this family does

You already manage Keeper tenant state with Keeper Manifest YAMLs on
disk. Sometimes the operator who needs to tweak the YAML is not a
developer - they're a compliance lead, a service-desk admin, or a
delegated team admin. Asking them to clone a repo, edit YAML in an
editor, and push a PR is friction. Asking them to open the Keeper Web
Vault and edit a record's multiline field is not.

`keeper-manifest-spec.v1` stores Keeper Manifest YAMLs as clear-text
records in the Keeper Vault, one record per YAML body. Each record
carries the YAML in a multiline typed field plus metadata (source path,
family hint, SHA-256, last-synced timestamp). The Vault browser renders
the multiline field as an in-place textarea - click, edit, save. The
`keeper-manifest pull` command reads the live YAML back to disk so the
GitOps workflow stays consistent.

## When to use it

- **Compliance teams** who need to edit policy YAML (rotation cadence,
  approval flows, audit-stream selectors) without owning a git repo.
- **Delegated administrators** in MSP-style setups who manage
  client-specific manifests and prefer the same UI they use for every
  other tenant configuration.
- **Auditor-friendly state** - every edit gets the standard Keeper
  audit trail (who edited, when, from where) without bolt-on tooling.

## Decline checklist

`keeper-manifest-spec.v1` is **not** the right tool when:

- The YAML carries secrets you do not want plaintext-readable in the
- The YAML changes are programmatic / CI-driven. The repo's plain
  files are already the right surface - this family is for human-driven
  edits.
- The YAML body is larger than ~64KB. Multiline custom fields render
  reliably below that ceiling.

## Lifecycle

```text
on-disk specs.yaml      ─▶  keeper-manifest apply  ─▶  records appear in Vault
       ▲                                                      │
       │                                                      │ (admin opens Web Vault,
       │ keeper-manifest pull  ◀── live YAML editable ◀───────┤  edits the multiline)
       │                                                      │
       └─────  GitOps watcher / human re-commit ──────────────┘
```

1. `keeper-manifest apply specs.yaml` - CREATE / UPDATE / DELETE rows
   land in the Vault folder pinned by `KEEPER_MANIFEST_SPECS_FOLDER`.
2. Operator opens the Vault browser, finds the record by title, clicks
   the `manifest_yaml` field, edits in place, saves.
3. `keeper-manifest pull specs.yaml` reads the live YAML back. When
   the live SHA-256 differs from the one pinned in the manifest, the
   command WARNs instead of failing because Web Vault edits are an
   intentional operator path, then writes the live YAML to the
   `source_path` declared on the entry.
4. Operator reviews the diff, commits the new YAML, re-applies.

## Round-trip integrity

Each entry carries an optional `sha256` field. If you set it, the
planner classifies live records:

- **NOOP** - live SHA-256 matches the manifest's pinned SHA-256. No
  action.
- **UPDATE** - manifest pinned SHA differs from live. The provider
  pushes the manifest's YAML to the live record.
- **CREATE** - manifest entry has no matching live record.
- **DELETE** (with `--allow-delete`) - live record exists, manifest
  omits its `uid_ref`.

If you do not set `sha256`, the planner uses the canonical SHA-256 of
the manifest's `manifest_yaml` text. That makes the family
opportunistically self-stable: re-running `apply` after a vault edit
will produce an UPDATE row, which is the correct behaviour (your local
YAML is the source of truth on apply).

## CLI surface

```bash
# Validate (offline)
keeper-manifest validate path/to/specs.yaml

# Plan (mock provider; lock gate runs)
keeper-manifest --provider mock plan path/to/specs.yaml

# Apply against a live tenant (saved-plan flow with pinned folder UID)
export KEEPER_MANIFEST_SPECS_FOLDER="<22-char-folder-uid>"
keeper-manifest --provider commander plan --json --out plan.json path/to/specs.yaml
keeper-manifest --provider commander apply --plan plan.json --expected-plan-sha256 <plan_sha256> path/to/specs.yaml

# Pull live YAML back to disk
keeper-manifest --provider commander pull path/to/specs.yaml --json
```

## Lock composition

`keeper-manifest-spec.v1` composes with the lock pre-loader the same
way every other family does. Add a `lock:` block at the manifest level
or on individual `specs[]` entries:

```yaml
schema: keeper-manifest-spec.v1
lock:
  mode: enforce            # default for every entry
  unlock: gitops
  reason: "Production manifests; edit in repo, never in vault"

specs:
  - uid_ref: spec.rotation-policy
    title: "Rotation policy"
    lock:                   # per-entry override
    manifest_yaml: |
      schema: rotation-policy.v1
      ...
```

When the lock gate fires on an UPDATE row, the planner exits with
`EXIT_CAPABILITY (5)` and lists which entries are sealed and how to
unlock them. The lock gate runs **before** any provider call, so a
sealed entry never touches the vault even if the provider would have
accepted the change.

## Vault browser editing surface

The default record type is `generalNote` - a Keeper built-in. It works
with no admin pre-registration; the multiline `manifest_yaml` field
renders as a textarea in the Vault browser. Edit, save, you're done.

If your enterprise admin pre-registers a custom `keeperManifestSpec`
record type (Web Vault → Admin Console → Record Types → Add), the
provider will use it transparently when you set `record_type:
keeperManifestSpec` on the manifest entry. The custom type buys:

- Monospace styling on the `manifest_yaml` field.
- Type-aware field templates so future spec records pre-populate the
  metadata labels.

We do **not** call any admin-set `register_record_type` Commander verb
from the SDK - the upstream API is not stable across Commander patch releases. The
`keeper record-type-add` and the SDK uses whatever you've defined.

## Environment variables

| Variable | Purpose |
|---|---|
| `KEEPER_MANIFEST_SPECS_FOLDER` | Explicit Keeper folder UID pin defining the spec-storage security boundary: discovery and existing-record mutations stay within that verified folder. Supply a UID, not a folder name. Distinct from `KEEPER_DECLARATIVE_FOLDER` so the secrets app and the spec app can be permissioned independently. |
| `KEEPER_MANIFEST_SPECS_FOLDER_NAME` | Folder path or name used only when no UID is pinned. Default: `/keeper-manifest-specs` at the vault root, independent of Commander's current folder. Each path component must match a unique personal folder name (case-insensitive); missing or ambiguous matches fail closed. No showcase/demo fallback or implicit UID lookup. |
| `KEEPER_MANIFEST_SPECS_KSM_CONFIG` | Path to the KSM config the spec-storage app uses. Distinct from the secrets-vault KSM config. |

A UID pin does not bypass ownership checks. The target folder and every
ancestor must be verified personal folders all the way to the vault root.
Shared or unknown ancestors, missing ancestry metadata, and cycles are
rejected. Spec records must be owned by the authenticated account; an
editable manifest ownership marker alone is not proof of vault ownership.
Shared-folder scopes remain unsupported because Commander may synthesize
their owner metadata.

For explicitly configured paths, a leading `/` selects the vault root;
relative paths start at Commander's current folder. Prefer a verified UID
pin to avoid name-resolution ambiguity.

## KSM application isolation

The family deliberately ships its own KSM-application contract
(`keeper-manifest-specs`). Operators can grant the spec app to one
audience (compliance leads, delegated admins) and the secrets app to a
different audience (platform engineers). The two apps share nothing -
no folder, no client secret, no rotation policy. Use
`KEEPER_MANIFEST_SPECS_KSM_CONFIG` to point the provider at the spec
app's config file.

## Provider status

| Status | Notes |
|---|---|
| Schema | **supported** - packaged JSON Schema validates offline. |
| Plan (mock) | **supported** - `--provider mock` produces deterministic CREATE / UPDATE / NOOP / DELETE rows. |
| Apply (mock) | **supported** - round-trip apply → edit → pull verified by the offline suite. |
| Apply (commander) | **partial** - the Commander backend wraps `keepercommander.commands.recordv3.RecordAddCommand` / `RecordEditCommand`; standard `generalNote` storage works without custom record-type registration. Live verification remains operator-gated. |
| Vault browser rendering | **expected behaviour pending live verification by operator** - the Vault browser is a Keeper Vault contract, not a Manifest contract; the multiline-field rendering has been verified by inspection but not by a live screenshot in this build. |
| Custom record type registration | **upstream-gap** - admin-set `register_record_type` is not exposed via the Commander Python module. Pre-register the custom record type via the Vault browser; the SDK uses whatever you've defined. |

## Worked example

See [`examples/use-cases/manifests-in-vault/specs.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/manifests-in-vault/specs.yaml).
The example declares two spec records (an `ai-token.v1` policy and a
`rotation-policy.v1` policy), shows the recommended `source_path`
shape, and is wired into the [use-cases README](../use-cases/README.md)
and the [capabilities tour](../capabilities/TOUR.md).
