# Safer change, recreate, and migrations

Operator guide for deletes, recreates, blast-radius checks, and Commander-first
imports.

## Two identities

| Identity | Meaning | Survives delete + reapply? |
|---|---|---|
| Manifest `uid_ref` | Stable logical name in your YAML | Yes, if you keep the same row |
| Keeper record UID | Vault/PAM object ID in the tenant | **No** - recreate mints a new UID |

Governance tools such as MCP `blast_radius` key primarily on `uid_ref`. Live
shares, Secrets Manager client configs, one-time shares, and scripts that bake
the Keeper UID do **not** automatically follow a recreate.

## Prefer update over delete

Use field updates whenever possible. Delete + apply is appropriate when you
intentionally replace an object and accept rematerializing consumers from the
manifest (shares, PAM links resolved by `uid_ref` at apply time).

Deletes require `--allow-delete`. Unmarked and foreign-managed rows are never
deletion candidates.

## Recreate warnings and UID map

When a single plan both **deletes** and **creates** the same `uid_ref`, plan and
apply emit a recreate warning. After apply, the UID continuity report lists:

- `uid_ref`
- previous Keeper UID (when known from live state)
- new Keeper UID (from create outcome)

Use that map to update any external systems that still hold the old UID.

## Blast radius before high-impact change

Ask "who depends on this?" before rotate, revoke, or delete:

```bash
# MCP / assistant: blast_radius tool with the manifest uid_ref
# Or inspect grants and dependencies in the manifest YAML
```

Manifest-scope blast radius covers declared dependencies and grants. Live
consumer hints (when available) add share / app linkages that still point at a
Keeper UID.

## Transactional migration publication and receipts

All `keeper-manifest migrate plan` and `keeper-manifest migrate from-*` converters
(`from-1password`, `from-aws`, `from-azure`, `from-gcp`, `from-vault`,
`from-kubernetes`, `from-env`, `from-keeper-ss`, and `from-cyberark`) publish
artifacts through a single staged transaction:

1. **Symlink and consent preflight**: Symlinked destination directories, parent
   segments, or in-directory entries are rejected before path resolution.
   Value-bearing converters require explicit `--allow-plaintext-output` consent
   before any directory or file is created.
2. **Private sibling staging (`0700`)**: Artifacts are rendered into a sibling
   `.km-migrate-stage-<token>` directory (`0700` directories, `0600` manifests
   and metadata, `0700` generated `.sh` helpers).
3. **Pre-publish schema and plan verification**: Every generated Keeper Manifest
   document (`keeper-vault.v1`, `keeper-vault-sharing.v1`,
   `secret-scanner-bridge.v1`, `pam-environment.v1`, and manifest extras) is
   validated via `validate_manifest(...)`, and `rewrite-plan.json` is
   structurally verified before visible publication. On any failure, staging is
   removed and the target path stays absent or untouched.
4. **Redacted receipt (`migration-receipt.json`)**: Each published bundle
   includes a `0600` `keeper-migration-receipt.v1` JSON receipt recording the
   converter name, UTC timestamp, record/artifact counts, and per-artifact
   SHA-256 digests (`redacted: true`, zero secret values).
5. **Backup and rollback**: Overwriting an existing directory backs up prior
   files into `.km-migrate-backup-<token>` (`0700`) and restores them
   automatically if a mid-commit write fails. Source-file rewrites (`migrate apply`)
   verify `source_sha256` and `line_sha256` across the whole plan before editing
   and automatically restore mutated files from `.ksm-backup` copies on mid-batch
   I/O failure.
6. **Scanner triage sanitization**: `from-keeper-ss` constrains
   `ai_triage_verdict` to an allowlist of safe classification tokens (mapping
   untrusted free-text to `unknown`) and rejects path traversal, control
   characters, or credential tokens inside `findings_file`.

## Commander-first migrations

### CyberArk PAM

1. Preview or delegate via `keeper-manifest migrate from-cyberark` (emits a
   schema-validated `pam-environment.v1` stub with `version: "1"` and a `0600`
   `migration-receipt.json`, while keeping `keepercommander` imports lazy for MCP
   isolation), or run Commander `pam project cyberark-import` directly.
2. `keeper-manifest export --tenant`, then `import`, to bring the new objects
   under management.
3. Manage ongoing drift with `plan` / `apply`.

Keeper Manifest does not replace the CyberArk import itself; it owns
declarative lifecycle after objects exist in Keeper.

### Password managers (for example Bitwarden)

1. Commander `import` (consider `--no-shortcuts` when folder paths must stay
   literal).
2. Export them with `keeper-manifest export --tenant --family keeper-vault.v1`
   and review the result.
3. Run `keeper-manifest import` on the ones you want managed, then continue with
   `plan` / `apply`. See [Adopt an existing tenant](adopt-existing-tenant.md).

### Nested shared folders (NSF)

Commander supports NSF helpers. Full Keeper Manifest NSF adoption and readback
need NSF-shaped fixtures and stable inventory; until then, treat NSF paths as
Commander-assisted and adopt into manifests carefully.

### CNAPP / CSPM queues

`pam cnapp` exists in Commander. Manifest ownership for queue remediation is
design-in-progress - do not claim full CNAPP-as-code until the family design
lands in the capability matrix.

## Enterprise policy readback

Some role enforcements write successfully but do not appear in Commander
inventory yet. Workaround: `--plan-ignore-fields enforcements` or accept that
re-apply is idempotent for other fields. Plan messaging calls this out when
relevant.

## Related

- Customer product direction: [`../about/WHATS_NEXT.md`](../about/WHATS_NEXT.md)
- Capability honesty: [`../capabilities/CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md)
- Upstream blockers: `../capabilities/COMPATIBILITY.md`
