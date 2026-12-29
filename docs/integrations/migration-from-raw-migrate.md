# Migration path - Keeper migration tool run-dirs into manifests

**Integration target:** [Keeper Migration Tool (`keeper-migrate`, `keeper_tenant_migrate` package)](https://docs.keeper.io/) run directories consumed by `keeper-manifest adopt`
**Support classification:** **tooling adjacent to Keeper Manifest families** - import helper obeys the same Capability Status boundaries as whichever families (`keeper-vault`, `pam-environment`, MSP, ...) appear in synthesized YAML (`CAPABILITY_STATUS.md` remains authoritative).

## What this gives you

Promote artefacts produced by Keeper's migration toolchain into reviewable Keeper Manifest YAML with integrity checks (`audit.log`, `manifest.csv.sha256`, `SHA256SUMS.txt`) preserved as evidence before `validate → plan → apply`.

Flows are ingestion → sanitization/`discover`-style scaffolding → reviewer edits → converge through standard CLI verbs.

## When you'd reach for it

Teams already fluent in Keeper's migration toolchain need a deterministic bridge into Git-reviewed manifests instead of juggling run-dirs indefinitely.

Retain raw run-dir immutability; treat Keeper Manifest manifests as forwards-looking desired state - not a raw dump replay.

## Shape

Migration tool rehearsal (confirm command names against the installed Keeper Migration Tool distribution):

```bash
keeper-migrate convert --source acme-export-sanitized.json --out ./acme-run-dir/
keeper-migrate records-import --directory ./acme-run-dir/
keeper-migrate verify --directory ./acme-run-dir/
keeper-manifest adopt ./acme-run-dir/ \
  --dry-run \
  --verbose \
  --output manifests/acme-imported-vault.yaml
```

Post-review convergence options (pick one consciously):

```bash
keeper-manifest adopt ./acme-run-dir/ --auto-approve
keeper-manifest --provider commander plan --json --out plan.json manifests/acme-imported-vault.yaml
keeper-manifest --provider commander apply --plan plan.json --expected-plan-sha256 <plan_sha256> --auto-approve manifests/acme-imported-vault.yaml
```

Marker adoption (`adopt`) differs from converge-through-manifest `apply`; know which invariant you intend.

## What's supported today

- `keeper-manifest adopt` with integrity verification pathways + alias handling for hyphen/underscore `records_export/` layouts.
- Standard `keeper-manifest validate` + `plan` on generated manifests using mock or Commander providers per family allowances.

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) dictates which manifests are authorized to `apply` with Commander.

## What's still upstream

Automatic reconciliation when migration tool emits unrecognized custom record defs - often requires supplemental Commander lookups (`--commander-config` path) plus manual `fields` population.

Upstream migration defects route to Keeper Migration Tool maintainers; Keeper Manifest rejects malformed evidence instead of guessing.

## How it combines

- Pair with `PRE_COMMIT_INTERCEPT.md` after adopting to ensure developers don't reintroduce plaintext secrets while editing manifests.
- Direct source and secret-store bridges (`keeper-manifest migrate plan` and `keeper-manifest migrate from-*`) stage outputs inside a `0700` `.km-migrate-stage-*` sibling directory, validate every generated family manifest before commit, enforce `--allow-plaintext-output` for value-bearing exports, and emit a redacted `0600` `migration-receipt.json` (`keeper-migration-receipt.v1`) with SHA-256 digests; see [`safer-change-and-migrations.md`](../operations/safer-change-and-migrations.md).
- Follow persona [`vault-records-admin.md`](../use-cases/vault-records-admin.md) when adopted vault rows need folder promotion logic.
- Use `pam-administrator.md` when migrating PAM-heavy exports into `pam-environment`.

## Try it

```bash
keeper-manifest --provider mock adopt \
    examples/02-adopt-manifest/fixtures/synthetic-run-dir/ \
    --dry-run \
    --output /tmp/acme-demo-import.yaml

keeper-manifest --provider mock validate /tmp/acme-demo-import.yaml
```

Adapt run-dir fixtures to sanitized lab copies before sharing cross-border.

## Where to go next

- **Examples:** [`examples/01-verify-existing-rundir/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/01-verify-existing-rundir/), [`examples/02-adopt-manifest/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/02-adopt-manifest/)
- **Operational runbooks:** [`docs/operations/output-contract-runbook.md`](../operations/output-contract-runbook.md), [`docs/operations/runbooks/01-routine-verification.md`](../operations/runbooks/01-routine-verification.md)
- **Audit chain semantics:** [`docs/architecture/audit-chain.md`](../architecture/audit-chain.md)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md)

## Design notes

`--skip-audit-verify` / `--skip-sha256` escape hatches belong to forensic/break-glass flows only - they disable chain-of-custody checks. Maintain paired adoption candidate manifests with reviewer sign-off before `--auto-approve`. When manifests show conflicts post-import, reconcile whether live tenant edits, manifests, or ownership markers drifted - the conflict resolver is **`plan`/`apply` conscience**, not the migration verifier alone.
