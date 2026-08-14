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

Ask “who depends on this?” before rotate, revoke, or delete:

```bash
# MCP / assistant: blast_radius tool with the manifest uid_ref
# Or inspect grants and dependencies in the manifest YAML
```

Manifest-scope blast radius covers declared dependencies and grants. Live
consumer hints (when available) add share / app linkages that still point at a
Keeper UID.

## Commander-first migrations

### CyberArk PAM

1. Run Commander `pam project cyberark-import` (or cleanup) as documented by Keeper.
2. `keeper-manifest discover` / `import` to adopt unmanaged rows and write
   ownership markers.
3. Manage ongoing drift with `plan` / `apply`.

Keeper Manifest does not replace the CyberArk import itself; it owns
declarative lifecycle after objects exist in Keeper.

### Password managers (for example Bitwarden)

1. Commander `import` (consider `--no-shortcuts` when folder paths must stay
   literal).
2. Discover / import with Keeper Manifest for ownership.
3. Continue with manifests for day-2 changes.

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
- Upstream blockers: [`../capabilities/UPSTREAM_BLOCKERS.md`](../capabilities/UPSTREAM_BLOCKERS.md)
