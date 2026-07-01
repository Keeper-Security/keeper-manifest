# KCM Import Findings

## Decision

`kcm-import` and `kcm-cleanup` are transport helpers, not declarative manifest families. They depend on Guacamole/KCM-side database state plus imperative operator inputs (database host, credentials, grouping flags, output path), so they do not fit the existing manifest source-of-truth contract.

## Keeper Manifest posture

- Add capability-guarded in-process helper support for Commander CLI / library transport paths only.
- Keep family registry unchanged. `keeper-manifest` still registers **58** declarative families.
- Do not claim live proof for these helpers yet.

## Why no new family

1. `kcm-import` is discovery/import style ingestion from external KCM/Guacamole data, not a desired-state manifest apply verb.
2. `kcm-cleanup` removes imported artifacts based on live project/config state rather than manifest-owned records.
3. Required inputs are operational flags (`--db-host`, `--db-user`, `--groups`, `--output`, `--yes`, etc.), not durable declarative fields we can safely round-trip.

## Current proof status

Live proof remains pending. The lab does not include a KCM / Guacamole database, so only offline parser/module probes and preview-safe helper wiring are covered in this repo.

## Next live-proof prerequisites

- Disposable KCM / Guacamole database fixture with non-secret sample rows
- Dedicated Commander smoke harness for `pam project kcm-import` and `pam project kcm-cleanup`
- Sanitized evidence showing guarded failure on missing capability and clean success on 18.0.9+
