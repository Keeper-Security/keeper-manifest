# G4 live apply — `msp-target-admin-bootstrap.v1` — 2026-05-14

**Subagent:** `msp-target-admin-bootstrap-G4-live-apply`
**MSP lab parent:** documented in `demo/msp-lab/manifests/00-msp-environment.yaml` (MSP admin via KSM record `gu9SvWBHRlPsmRhtjvRX9A`; wrapper `demo/msp-lab/scripts/with-msp-auth.sh`).
**Evidence class:** sanitized operator transcript (no passwords; `stashed_record_uid` prefixes only).

## Why ephemeral manifests?

Committed manifests under `demo/msp-lab/manifests/01-mc-admin-bootstraps/*.yaml`
bind emails that remain entangled with **invited-user NOOP baselines**
(G3 evidence 41–42 / INDEX 36–37 narrative). To prove **live CREATE apply**
without a teardown dance, G4 used **fresh `+lab` addresses** on
`augenblik.eu` in one-off YAML under `/tmp` (not committed).

| MC slug    | `target_mc` | `uid_ref`              | Email (committed domain pattern)           |
|-----------|-------------|-------------------------|--------------------------------------------|
| acme-corp | 329108      | `g4-labcorp-20260514`   | `msawczyn+labg4corp01@augenblik.eu`        |
| acme-pam  | 329110      | `g4-labpam-20260514`    | `msawczyn+labg4pam01@augenblik.eu`         |

## Commander / CLI semantics

- `keeper-manifest plan --provider commander --json <path>` emits valid JSON then exits **`2`** when the plan carries CREATE/UPDATE/DELETE rows (`EXIT_CHANGES`). This is normal for “there is work to do.”
- Second pass after successful apply: `summary.create=0`; CLI exits **`0`**. JSON may still contain one `kind: "noop"` reconciliation row (Phase F email secondary key).

## Phase 2 — Live plan

### acme-corp (`/tmp/g4-live-msp-bootstrap-acme-corp.yaml`)

`summary`: `create: 1`, `noop: 0`. One change: `kind: "create"` for `g4-labcorp-20260514`.

### acme-pam (`/tmp/g4-live-msp-bootstrap-acme-pam.yaml`)

`summary`: `create: 1`, `noop: 0`. One change: `kind: "create"` for `g4-labpam-20260514`.

## Phase 3 — Live apply

Wrapper:

`demo/msp-lab/scripts/with-msp-auth.sh python3 -m keeper_manifest.cli apply --provider commander --yes <manifest>`

(No `--json` on `apply` in current CLI.)

| MC        | Exit | `keeper_uid` (verification) | `stashed_record_uid` (prefix only) |
|----------|------|----------------------------|-------------------------------------|
| acme-corp | 0   | `1413508096851976`         | `J5Foi6…` (apply table)             |
| acme-pam  | 0   | `1413516686786568`         | `LknVsn4…` (apply table)            |

**Vault search note:** a direct `keeper --batch-mode search …` probe with MSP config was attempted but **hung** in this environment (process killed after ~3.5m). Credential landing is asserted from **Commander apply outcome** (`stashed_record_uid` + `CreateEnterpriseUserCommand` design).

## Phase 4 — Idempotent replan

Re-ran `plan --json` on the **same** ephemeral manifests.

| MC        | `summary.create` | `summary.noop` | Exit |
|----------|------------------|-----------------|------|
| acme-corp | 0               | 1               | 0    |
| acme-pam  | 0               | 1               | 0    |

Interpretation: **no actionable deltas**; second `apply` would be inactive for these rows (bootstrap already present + email-linked).

## Operators

Executed under full lab authorization; teardown of the two new admins was **not** performed (persistent lab personas; aligns with MSP admin vault stash pattern).
