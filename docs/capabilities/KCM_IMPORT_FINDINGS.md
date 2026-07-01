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

## Live proof — 2026-07-01 (Commander 18.0.9, disposable KCM appliance)

Live-validated end-to-end against a disposable KCM appliance (`keeper/guacamole:2` +
`keeper/guacd:2` + `postgres:15-alpine`) with the licensed KCM web app healthy and a
seeded Guacamole PostgreSQL schema (3 sample connections). Ran against the lab tenant
sandbox; reversible; no production impact.

- **Driver prerequisite:** `pam project kcm-import` imports `psycopg2` directly. With no
  driver installed the CLI surfaced an opaque `An unexpected error occurred: 'NoneType'
  object is not iterable.`; the in-process path raised the accurate
  `CommandError: kcm-import: PostgreSQL driver not found. Install psycopg2`.
  Root cause = missing `psycopg2` in the runtime env (env dependency gap, not a manifest
  bug). Commander's CLI error mapping obscures the driver-missing condition — a reporting
  wart worth an upstream note. Fix: install `psycopg2-binary` in the runtime venv.
- **Dry-run:** preview reported **3 resources + 3 users**, no vault changes.
  Connections seen: `lab-linux-ssh-01` (ssh), `lab-windows-rdp-01` (rdp),
  `lab-rocky-ssh-02` (ssh).
- **Real import** (extend mode into existing PAM config `<uid:f4f0a28e>`, DB password
  record `<uid:dc9a0986>`): created **6 records — 3 pamMachine + 3 pamUser, 0 errors**
  (3 users flagged password-less, expected for KCM rows without stored creds).
- **Cleanup:** `kcm-cleanup --name` targets a `<project> Configuration` PAM config, which
  extend-mode imports reuse rather than create, so name/UID cleanup did not map to the
  extend-mode footprint (Commander limitation for extend-mode). Equivalent cleanup
  performed via the command's own delete path (KCM-prefixed records + import report
  record removed); post-cleanup scan = **0 KCM records remaining**.
- **Transport-helper parity:** the `keeper-manifest` library transport path
  (`_CommanderSdkAdapter._apply_pam_project(subcommand="kcm-import")`) is reachable and
  delegates to the same `PAMProjectKCMImportCommand`; a guarded dry-run returned the same
  3-resource/3-user preview. It stays scaffold-gated behind
  `KEEPER_MANIFEST_LIBRARY_PROVIDER_LIVE` (operator nod), so the promoted live path today
  is the direct Commander command.

No secrets, passwords, license bytes, or DSNs are recorded here; UIDs are fingerprinted.
