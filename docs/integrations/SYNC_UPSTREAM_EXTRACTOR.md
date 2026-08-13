# `sync_upstream.py` - Commander surface extractor

**Integration target:** Maintainer script [`scripts/sync_upstream.py`](https://github.com/Keeper-Security/keeper-manifest/blob/main/scripts/sync_upstream.py) producing [`docs/capabilities/CAPABILITY_MATRIX.md`](../capabilities/CAPABILITY_MATRIX.md) and a maintainer-only `capability-snapshot.json` kept outside the published documentation set.
**Support classification:** **tooling / CI** - not customer operational software; honesty for integration claims still routes through [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) + [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md).

## What this gives you

Imports an allowlisted tuple of Commander `GroupCommand` / leaf command classes (`PAMProjectCommand`, `PAMRbiCommand`, SCIM/Automator/Trash groups, filtered enterprise commands) and emits a snapshot JSON + human matrix so documentation tracks the pinned Commander checkout (`.commander-pin`).

Keeps “which argv exists” statements reviewable without blindly crawling `keepercommander.commands`.

## When you'd reach for it

Run (or extend registrations) whenever a family needs a documented Commander mapping and you want CI to fail if the upstream class disappears at the pinned SHA.

Stop short of dynamic `pkgutil` walks - determinism beats completeness for security reviewability.

## Shape

```bash
python3 scripts/sync_upstream.py            # regenerate artefacts
python3 scripts/sync_upstream.py --check    # CI gate: compare working tree to committed snapshot
```

Default local checkout expects a parallel [Commander](https://github.com/Keeper-Security/Commander) repository at `../Commander` aligned with `.commander-pin` (CI clones to the same relative layout).

## What's supported today

- Registry entries covering PAM import/extend, RBI edit hooks, curated enterprise getters, README parsing helpers for **`pam_import` JSON shapes**.
- Stability hooks stripping environment noise before `--check`.

## What's still upstream

Optional JSON registry file for non-Python editors to propose mappings without touching code; versioned JSON schema for maintainer capability snapshot outputs.

Automated ingestion of Commander marketing docs unchanged - script remains argv-oriented.

## How it combines

- Pair with Capability Status authoring when `Supported` narratives need class citations mirrored in MATRIX.
- Persona-neutral but relevant to `security-architect.md` reviewers auditing honesty.

## Try it

```bash
git -C "$(git rev-parse --show-toplevel)" show HEAD:.commander-pin
python3 scripts/sync_upstream.py --check
```

## Where to go next

- **ADR context:** [`docs/adr/v2-roadmap-decisions.md`](../adr/v2-roadmap-decisions.md) (upstream coverage decision referenced in legacy notes)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md)
- **Script entrypoint:** [`scripts/sync_upstream.py`](https://github.com/Keeper-Security/keeper-manifest/blob/main/scripts/sync_upstream.py)

## Design notes

Constructor side-effects on import dictate minimal surface imports; never use `main()` pathways. Split large registry expansions across PRs when diffs become unreadable. Commander refactors relocate modules; each registry row must be covered by `--check` so failures happen in CI, not production docs. Keep `commander_sha` synchronized with `.commander-pin` (40-char hash in JSON metadata; short hash in matrix title when script emits it).
