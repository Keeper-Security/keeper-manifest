# Personal shared-folder candidates - governance report, not a manifest family

**Family schema:** _(reporting subcommand; consumes vault inventory + audit)_  
**Support classification:** aligns with supported compliance/report posture in [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) for Commander-backed reports with redaction switches - this specific subcommand is a read-only report (`keeper-manifest report personal-shared-candidates`), not listed separately in the matrix family table.

## Detection signals

Each candidate record accumulates up to four independent signals (combined score 0.0-4.0):

| Signal | Weight | Meaning |
| --- | ---: | --- |
| `multi_user_access` | +1.0 | Distinct accessors in the audit lookback window |
| `shared_asset_name` | +1.0 | Title patterns suggesting shared infrastructure |
| `personal_root` | +1.0 | No known shared-folder link |
| `unprotected_rotation_target` | +1.0 | Rotation-eligible type without policy coverage |

Default threshold `--min-score 2.0` surfaces anything with two or more strong cues.

## What this gives you

Score vault records that *behave like shared secrets* while still residing in personal contexts: multi-user accessors, naming heuristics, missing shared-folder linkage, and rotation-policy gaps. Operators receive a ranked checklist for promoting records into shared folders with proper policy.

## When you'd reach for it

Reach for this during access reviews, offboarding prep, or rotation hygiene programs when you need evidence-backed promotion queues instead of manual spreadsheets.

The report is intentionally read-only: it never moves records, which makes it safe to run from a bastion or auditor workstation that is allowed to list vault metadata and audit envelopes but must not mutate tenant objects. Use CSV or JSON output when the consumer is a ticketing system, and rich tables when humans are deciding promotion order in a meeting.

## Shape

No manifest schema - invoke the report directly:

```
keeper-manifest report personal-shared-candidates --days 30 --min-score 2.0 --json
```

## Output modes

Rich tables suit interactive terminals. `--json` feeds automation (each row includes `record_uid`, `score`, `signals[]`, accessor counts, and booleans described in [`examples/reports/personal-shared-sample-output.json`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/reports/personal-shared-sample-output.json)). `--csv` mirrors JSON columns with pipe-separated signals for spreadsheet filters.

## What's supported today

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) enumerates compliance/report capabilities with redaction guidance; personal-shared-candidates reuses Commander read surfaces (`get-audit-report`, `list-records`, `shared-folder-list`) documented in the prior memo - still **read-only**.

Operators need a Commander session that can pull audit JSON and record inventories compatible with those commands. The subcommand inherits the same hygiene expectations as other reports: prefer `--quiet` + fingerprinting when evidence leaves a regulated boundary, matching the minimization guidance repeated across status for audit exports.

## What's still upstream

Automatic promotion or record moves are **not** part of the command - you still use vault manifests + UI/Commander moves after review.

## How it combines

- After promotion, model folders with `keeper-vault.v1` / `keeper-vault-sharing.v1` ([`examples/use-cases/vault-records-admin/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/vault-records-admin/)).
- Add `rotation-policy.v1` when candidates show `unprotected_rotation_target`.
- Fingerprint UIDs via `--quiet` for tickets (mirrors compliance reporting hygiene in status).

## Try it

```
keeper-manifest report personal-shared-candidates --json --quiet
```

## Where to go next

- **Persona walkthrough:** [`docs/use-cases/vault-records-admin.md`](../use-cases/vault-records-admin.md)
- **Sample JSON:** [`examples/reports/personal-shared-sample-output.json`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/reports/personal-shared-sample-output.json)
- **Architecture context:** [`docs/architecture/intent-vs-reality.md`](../architecture/intent-vs-reality.md)

## Design notes

Core scoring lives in `keeper_manifest/core/personal_shared_analyzer.py` (pure functions); CLI glue sits in `keeper_manifest/cli/_report/personal_shared.py`. Signals: `multi_user_access`, `shared_asset_name`, `personal_root`, `unprotected_rotation_target`, combined ≥ `--min-score` (default 2.0). CSV mode pipes `signals` with `|`.

Raising `--min-score` to `3.0` or `4.0` suppresses noisy rows when you only want multi-signal agreement; extending `--days` widens audit lookback at the cost of heavier Commander queries. The analyzer is unit-tested against synthetic dicts - when Commander JSON shape changes on upgrade, fix normalizers in the CLI wrapper instead of weakening the pure scorer.

Promotion remains a human+UI/Commander step on purpose: automated moves would bypass record-owner attestation and can break entitlements. After promotion, re-run the report to confirm the record no longer scores as `personal_root`.

Fleet-scale tenants should schedule reports off-peak: audit JSON pulls scale with activity volume; combine `--days` tuning with sampled MAC environments before pointing automation at production tenants.

Archive CSV outputs with the same retention class as the audit logs they summarize - personal candidates often include record titles with sensitive hostnames.

Consider quarterly reruns with fixed seeds (`--min-score`, `--days`) to trend improvement or regression - leadership reviews digest deltas better than one-off snapshots.
