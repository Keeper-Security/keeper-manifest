# Discover unmanaged PAM rows - from exported JSON to adoption stubs

**Family schema:** _(workflow; emits `pam-environment.v1` stubs)_  
**Support classification:** Offline JSON ingestion is supported; Commander-direct discovery is **not** - see [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) (discover is a CLI workflow, not a separate registered family).

## What this gives you

`keeper-manifest discover` reads Commander-shaped **PAM project JSON** from disk, compares each lifted resource and user row against the Keeper Manifest ownership marker, and writes a YAML stub containing only **unmanaged** rows (everything without an SDK-owned marker). A printed table lists what was found; the output file is ready for review, tightening, and adoption.

The emitted stub preserves structural keys (`projects`, `shared_folders`, `gateways`, `pam_configurations`) when present in the lifted manifest so downstream validation sees a coherent graph, but only resources/users missing markers are populated in the `resources` / `users` arrays with `manager: discovered` annotations for visibility in diffs.

## When you'd reach for it

To read a live tenant, use [`export --tenant`](../operations/adopt-existing-tenant.md) instead. Reach for `discover` after you persist a project snapshot (`pam-project.json` or export-equivalent), when you suspect console drift or pre-manifest imports. Use it when you want a managed baseline: unmanaged rows become visible in Git before anyone runs apply.

This is also the bridge from "we have JSON" to "we have declarative YAML": the same snapshot flow is documented in the snapshot walkthrough; discover never opens a live Commander session by design.

## Shape

Input is JSON (not shown here). Output is a minimal `pam-environment.v1` manifest with `manager: discovered` on unmanaged resources and users:

```yaml
schema: pam-environment.v1
version: "1"
name: acme-discovered-stub

gateways: []
pam_configurations: []
resources:
  - uid_ref: res.acme.new-host
    type: pamMachine
    title: "acme-new-host-01"
    manager: discovered
```

## What's supported today

`keeper-manifest discover --input <project.json> -o <stub.yaml>` works with the **mock** JSON path. Passing `--provider commander` raises `CapabilityError` ("does not query Commander directly; use an exported PAM JSON file"). That behavior is intentional: live discovery loops belong in export tooling, not in this subcommand.

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) positions the overall platform on Commander Service Mode; discover itself is an offline adapter atop saved JSON.

## What's still upstream

`discover` needs a project JSON file. For live inventory, use `keeper-manifest export --tenant`.

## How it combines

- Follow `export` / `python3 -P -m keeper_manifest.cli export` to normalize Commander JSON into annotated YAML when you want full parity lifts, not only unmanaged stubs.
- Pair with `keeper-manifest import` after you replace `manager: discovered` with real intent and markers when adopting rows.
- Pair with persona `pam-administrator` examples when grounding `uid_ref` and gateway handles (`gw.acme-prod`, `cfg.acme-prod`).

In CI, treat discover as a generator step: commit the stub to a branch, require human review, then replace `manager: discovered` with normal metadata before any `apply`. Do not pipe discover output straight into production apply pipelines without that review gate - the stub is a diagnostic snapshot, not finished desired state.

## Try it

```
keeper-manifest discover --input pam-project.json -o unmanaged-stubs.yaml
keeper-manifest validate unmanaged-stubs.yaml
keeper-manifest import unmanaged-stubs.yaml --dry-run
```

## Where to go next

- **Snapshot walkthrough:** [`docs/start/snapshot-existing-tenant.md`](../start/snapshot-existing-tenant.md)
- **Persona index:** [`docs/use-cases/README.md`](../use-cases/README.md)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md#supported)

## Design notes

Implementation lives in `src/keeper_manifest/cli/discover.py`. Unmanaged detection strips `custom_fields`, lifts `pam_data.resources` / `pam_data.users` when top-level lists are absent, and skips rows whose live JSON carries a decoded marker with the SDK manager name. Resource limits: `KEEPER_MANIFEST_DISCOVER_MAX_INPUT_BYTES` and `KEEPER_MANIFEST_DISCOVER_MAX_JSON_DEPTH` bound oversized or absurdly nested paste attacks. Exit **5** (`_EXIT_CAPABILITY`) is used for the Commander provider misuse path; JSON/read failures exit **1**.

When the printed table shows `(none)` but operators expect drift, verify the input JSON actually includes the unmanaged rows - export tooling that filters `custom_fields` too aggressively can strip markers and make managed rows look unmanaged (or vice versa). Always regenerate JSON from the same Commander pin described in [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md).

Name manifests deterministically (`acme-discovered-stubs`) so repeated CI runs do not churn meaningless diffs solely from random defaults.

If automation wraps discover, propagate non-zero failures when JSON ingest fails - silent fallbacks to empty `{}` create false negatives ("nothing unmanaged") that are worse than hard errors.

Stamp discovered manifests with repo metadata (`# generated-from: pam-project.json sha256:...`) in commit messages instead of YAML comments - schema purity avoids accidental parser issues.

CI should retain only a redacted structural summary and a SHA-256 digest of the
input JSON. Never archive raw Commander input: it can contain credential fields,
PAM record data, and internal topology. Operators who need to reproduce a run
must keep the original artifact in an access-controlled vault or workspace.
