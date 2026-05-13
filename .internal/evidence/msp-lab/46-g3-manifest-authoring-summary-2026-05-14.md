# G3 — `msp-target-admin-bootstrap.v1` manifest authoring + pre-bootstrap teardown helper

**Date:** 2026-05-14
**Branch:** `chore/initial-drop`
**Baseline:** G2 commit `ecadb52` (+ INDEX commit `50f7d0e`)
**Scope:** Author 5 per-MC bootstrap manifests, prove validate / mock-plan / live-plan green, author (but do not execute) the orphan-invite teardown helper for G4.
**Status:** GO for G4

---

## Evidence numbering scheme

Picked the simpler scheme: smokes at **41–45**, summary at **46** (no gap).

| File range | Contents |
|---|---|
| 39 | Combined offline validate log |
| 40-* | Mock-plan JSON + err, one pair per MC |
| 41-* | Live plan-only smoke (acme-corp) |
| 42-* | Live plan-only smoke (acme-pam) |
| 43-* | Live plan-only smoke (acme-policy) |
| 44-* | Live plan-only smoke (acme-msp-child) |
| 45-* | Live plan-only smoke (acme-agents) |
| 46 | This summary doc |

---

## Block 1 — Manifest authoring

5 manifests authored under `demo/msp-lab/manifests/01-mc-admin-bootstraps/`. Each manifest declares **one** `admin_bootstrap` row using only the minimum required fields (`uid_ref`, `email`, `name`). `node`, `folder`, and `verbose` are deliberately omitted so the provider defaults apply (node = MC root; folder = MSP admin's personal user folder; verbose = false).

| Manifest path | `target_mc` | `uid_ref` | `email` | `name` |
|---|---|---|---|---|
| `01-mc-admin-bootstraps/acme-corp.yaml`      | 329108 | `acme-corp-admin`      | `msawczyn+acme-corp-admin@augenblik.eu`      | Acme Corp Admin |
| `01-mc-admin-bootstraps/acme-pam.yaml`       | 329110 | `acme-pam-admin`       | `msawczyn+acme-pam-admin@augenblik.eu`       | Acme PAM Admin |
| `01-mc-admin-bootstraps/acme-policy.yaml`    | 329111 | `acme-policy-admin`    | `msawczyn+acme-policy-admin@augenblik.eu`    | Acme Policy Admin |
| `01-mc-admin-bootstraps/acme-msp-child.yaml` | 329109 | `acme-msp-child-admin` | `msawczyn+acme-msp-child-admin@augenblik.eu` | Acme MSP Child Admin |
| `01-mc-admin-bootstraps/acme-agents.yaml`    | 329107 | `acme-agents-admin`    | `msawczyn+acme-agents-admin@augenblik.eu`    | Acme Agents Admin |

Cross-checked the 5 `target_mc` enterprise_ids against:
- `demo/msp-lab/manifests/00-msp-environment.yaml` (the MSP-provisioning manifest — but enterprise IDs there are an outcome, not declared; the IDs in the inventory table were verified against the G2 evidence files, e.g. `37-g2-collision-plan-smoke-2026-05-14.json` whose `keeper_uid="1413508096851974"` corresponds to acme-corp's orphan, and the live plan output in this block shows the matching `target_mc`).
- `demo/msp-lab/manifests/01-mc-admin-users/<slug>.yaml` (rejected email-invite path — preserved untouched per dispatch constraint; same `uid_ref` + `email` for parity).
- `demo/msp-lab/manifests/02-mc-admin-roles/<slug>.yaml` (role-attach manifests — same `uid_ref` + `target_mc`, so post-G4 the Phase F email-match resolves the same admin user for "Keeper Administrator" attach).

---

## Block 2 — Offline validate

Combined log: `.internal/evidence/msp-lab/39-validate-mc-admin-bootstraps-2026-05-14.log` (30 lines).

Command per manifest:

```bash
python3 -m keeper_manifest.cli.main validate demo/msp-lab/manifests/01-mc-admin-bootstraps/<slug>.yaml
```

| Manifest | Exit | Output (verbatim) |
|---|---|---|
| acme-corp.yaml      | 0 | `ok: schema-valid (msp-target-admin-bootstrap.v1); uid_ref graph + online stages skipped (PAM-only until docs/PAM_PARITY_PROGRAM.md provider slices land).` |
| acme-pam.yaml       | 0 | (same as above) |
| acme-policy.yaml    | 0 | (same as above) |
| acme-msp-child.yaml | 0 | (same as above) |
| acme-agents.yaml    | 0 | (same as above) |

**Result: 5/5 exit 0.** Matches G2's smoke validation output (`evidence/34-g1-validate-smoke-2026-05-14.log` line 1).

---

## Block 3 — Mock-plan per MC

Command per manifest:

```bash
python3 -m keeper_manifest.cli.main --provider mock plan \
    demo/msp-lab/manifests/01-mc-admin-bootstraps/<slug>.yaml --json \
    > .internal/evidence/msp-lab/40-mock-plan-mc-admin-bootstraps-<slug>-2026-05-14.json \
    2> .internal/evidence/msp-lab/40-mock-plan-mc-admin-bootstraps-<slug>-2026-05-14.err
```

Mock provider has an empty tenant view → no email match → every row plans as CREATE.

| MC slug | Exit | Summary (`{c, u, d, conf, n}`) | Change row |
|---|---|---|---|
| acme-corp      | 2 | `{1, 0, 0, 0, 0}` | `kind=create`, `resource_type=msp_target_admin_bootstrap`, `uid_ref=acme-corp-admin`, `keeper_uid=null`, `after.stashed_record_uid=null` |
| acme-pam       | 2 | `{1, 0, 0, 0, 0}` | same shape, `uid_ref=acme-pam-admin` |
| acme-policy    | 2 | `{1, 0, 0, 0, 0}` | same shape, `uid_ref=acme-policy-admin` |
| acme-msp-child | 2 | `{1, 0, 0, 0, 0}` | same shape, `uid_ref=acme-msp-child-admin` |
| acme-agents    | 2 | `{1, 0, 0, 0, 0}` | same shape, `uid_ref=acme-agents-admin` |

**Result: 5/5 exit 2 with 1 CREATE each.** Matches the spec exactly — mock provider implements the new family's diff path identically to the live wire's empty-tenant case. No surprises (the G2 mock-provider stub `keeper_manifest/providers/mock.py` exposes the bootstrap discovery method correctly).

`.err` files contain only the standard `<frozen runpy>:130: RuntimeWarning` from `-m keeper_manifest.cli.main`, identical to the 21-* convention used by 02-mc-admin-roles.

---

## Block 4 — Live plan-only smoke (pre-teardown)

Command per manifest (5s sleep between each, per L063 mitigation):

```bash
demo/msp-lab/scripts/with-msp-auth.sh python3 -m keeper_manifest.cli.main \
    --provider commander plan demo/msp-lab/manifests/01-mc-admin-bootstraps/<slug>.yaml --json \
    > .internal/evidence/msp-lab/<NN>-commander-plan-mc-admin-bootstraps-<slug>-pre-teardown-2026-05-14.json \
    2> .internal/evidence/msp-lab/<NN>-commander-plan-mc-admin-bootstraps-<slug>-pre-teardown-2026-05-14.err
sleep 5
```

Wall-clock per `[NN] <slug> start → exit at`:

| NN | MC slug | Start (UTC) | Exit at (UTC) | Duration |
|---|---|---|---|---|
| 41 | acme-corp      | 14:03:30 | 14:03:55 | ~25s |
| 42 | acme-pam       | 14:04:00 | 14:04:35 | ~35s |
| 43 | acme-policy    | 14:04:40 | 14:05:08 | ~28s |
| 44 | acme-msp-child | 14:05:13 | 14:05:36 | ~23s |
| 45 | acme-agents    | 14:05:41 | 14:06:12 | ~31s |

Plan shape per MC (asserted by `python3 -c '...'` post-processing — see `_validate_5_live_plans.py` invocation in this dispatch's tool transcript; values verified against the inventory table):

| NN | MC slug | Exit | Summary | `kind` | `uid_ref` | `keeper_uid` (live) | Inventory `keeper_uid` | Match | `reason` contains "email match" |
|---|---|---|---|---|---|---|---|---|---|
| 41 | acme-corp      | 0 | `{0, 0, 0, 0, 1}` | noop | acme-corp-admin      | `1413508096851974` | `1413508096851974` | YES | YES |
| 42 | acme-pam       | 0 | `{0, 0, 0, 0, 1}` | noop | acme-pam-admin       | `1413516686786566` | `1413516686786566` | YES | YES |
| 43 | acme-policy    | 0 | `{0, 0, 0, 0, 1}` | noop | acme-policy-admin    | `1413520981753862` | `1413520981753862` | YES | YES |
| 44 | acme-msp-child | 0 | `{0, 0, 0, 0, 1}` | noop | acme-msp-child-admin | `1413512391819270` | `1413512391819270` | YES | YES |
| 45 | acme-agents    | 0 | `{0, 0, 0, 0, 1}` | noop | acme-agents-admin    | `1413503801884678` | `1413503801884678` | YES | YES |

**Result: 5/5 exit 0, 5/5 NOOP, 5/5 keeper_uid match inventory.**

The Phase F email-as-secondary-key match (commit `4adee05`) routes the new family's diff identically to the way 02-mc-admin-roles already routes — the diff engine in `keeper_manifest/core/msp_target_admin_bootstrap_diff.py` (G2) uses the same `_index_users_by_email()` pattern as `keeper_manifest/core/enterprise_diff.py`. The live wire surfaces the orphan's `keeper_uid` from the in-MC `discover_enterprise_for_target_mc` call (G2 mixin `discover_target_admin_bootstrap_users`).

### L063 in-the-wild

```bash
grep -c "Retrying login after TOTP rotation race" \
    .internal/evidence/msp-lab/4{1,2,3,4,5}-commander-plan-mc-admin-bootstraps-*-pre-teardown-2026-05-14.err
```

Result: **0 hits across all 5 `.err` files.** No TOTP rotation race observed during the 5 sequential live plans — the 5-second inter-plan sleep was sufficient. Each `.err` file is 2 lines: the `<frozen runpy>` RuntimeWarning + `Successfully authenticated with Master Password`. Identical to G2's smoke evidence 36-* / 37-*.

---

## Block 5 — Pre-bootstrap teardown helper

**Path:** `demo/msp-lab/scripts/teardown-orphan-invites.sh` (205 lines, executable).

**NOT executed by G3.** Authored for G4's live dispatch.

### What it does

1. Bash wrapper validates args (`--dry-run` short-circuits to print intent; LIVE mode `exec`s into a python heredoc through `with-msp-auth.sh`).
2. The python heredoc:
   - Imports `keeper_manifest.auth.helper.KsmLoginHelper` and `keepercommander.commands.{enterprise,msp}` (lazy-imports — clean error messages if missing).
   - Loads MSP admin creds from KSM record `gu9SvWBHRlPsmRhtjvRX9A` (env vars set by `with-msp-auth.sh`).
   - `helper.keeper_login(**creds)` → MSP `KeeperParams` (with the L063 auto-retry envelope from commit `379cade`).
   - For each `(mc_id, email)` tuple (the 5 orphans in inventory order):
     - `SwitchToMcCommand().execute(params, mc=str(mc_id))`
     - `EnterpriseUserCommand().execute(params, email=[email], delete=True, force=True)`
     - `SwitchToMspCommand().execute(params)` (in `finally`, so MSP scope is restored even on delete failure).
     - 6-second sleep between MCs (L063 mitigation).
   - Per-MC errors are captured into a `failures` list; the script exits 1 if any MC failed and exits 0 if all 5 succeeded.

### Why not "with-msp-auth.sh python3 -m keepercommander -c '...'"

The dispatch template suggested that pattern, with the caveat to check. Two reasons we use the in-process Python driver instead:
1. `with-msp-auth.sh` sets `KEEPER_MANIFEST_*` env vars; `keepercommander` would require its own `KEEPER_EMAIL` / `KEEPER_PASSWORD` / `KEEPER_TOTP_SECRET` exports — duplication of credential resolution.
2. `enterprise-user --delete` operates against the current Commander session's enterprise scope. The orphans live in 5 different MCs (5 different enterprise_ids), so a flat per-email shell loop would delete from MSP scope and miss the target. We need `SwitchToMc` / `SwitchToMsp` around each delete; that's natural in-process and awkward over a shell command boundary.

### Dry-run verification (safe — no Commander calls)

```bash
$ demo/msp-lab/scripts/teardown-orphan-invites.sh --dry-run
== teardown-orphan-invites.sh ==
Date:     2026-05-14 14:09:26 UTC
Mode:     DRY-RUN
Targets:  5 orphan(s) across 5 MCs

would: SwitchToMc(329108) → enterprise-user --delete msawczyn+acme-corp-admin@augenblik.eu --force → SwitchToMsp
would: SwitchToMc(329110) → enterprise-user --delete msawczyn+acme-pam-admin@augenblik.eu --force → SwitchToMsp
would: SwitchToMc(329111) → enterprise-user --delete msawczyn+acme-policy-admin@augenblik.eu --force → SwitchToMsp
would: SwitchToMc(329109) → enterprise-user --delete msawczyn+acme-msp-child-admin@augenblik.eu --force → SwitchToMsp
would: SwitchToMc(329107) → enterprise-user --delete msawczyn+acme-agents-admin@augenblik.eu --force → SwitchToMsp

== done (DRY-RUN — no Commander calls issued) ==
```

Bash syntax check (`bash -n`) and embedded-python compile-check both pass.

### Execution prerequisites (for G4)

- `~/.keeper/ksm-config.json` bound to lab KSM app `wxNn0UfiavpSDehFzg8Mig` and readable.
- KSM record `gu9SvWBHRlPsmRhtjvRX9A` still holds the MSP admin's login + password + oneTimeCode fields.
- `python3 -c "import keepercommander, keeper_manifest.auth"` returns clean (verified during G3 authoring).
- The MSP admin's device is approved against `keepersecurity.com` (G2 evidence 36-* / 37-* shows this state is current).
- The 5 orphan emails in the inventory table still occupy `keeper_uid` per Block 4 — if any orphan has already been deleted manually, the corresponding switch+delete will fail; the script captures the failure but continues to the next MC.

---

## File list + line counts

```
demo/msp-lab/manifests/01-mc-admin-bootstraps/
├── acme-agents.yaml                    46 lines (2112 bytes)
├── acme-corp.yaml                      65 lines (3122 bytes)
├── acme-msp-child.yaml                 45 lines (2055 bytes)
├── acme-pam.yaml                       45 lines (1986 bytes)
└── acme-policy.yaml                    45 lines (2046 bytes)

demo/msp-lab/scripts/
└── teardown-orphan-invites.sh         205 lines (7819 bytes)

.internal/evidence/msp-lab/
├── 39-validate-mc-admin-bootstraps-2026-05-14.log                              30 lines
├── 40-mock-plan-mc-admin-bootstraps-{acme-*}-2026-05-14.json                 5×34 lines
├── 40-mock-plan-mc-admin-bootstraps-{acme-*}-2026-05-14.err                  5× 1 line
├── 41-commander-plan-mc-admin-bootstraps-acme-corp-pre-teardown-...           38 lines
├── 42-commander-plan-mc-admin-bootstraps-acme-pam-pre-teardown-...            38 lines
├── 43-commander-plan-mc-admin-bootstraps-acme-policy-pre-teardown-...         38 lines
├── 44-commander-plan-mc-admin-bootstraps-acme-msp-child-pre-teardown-...      38 lines
├── 45-commander-plan-mc-admin-bootstraps-acme-agents-pre-teardown-...         38 lines
└── 46-g3-manifest-authoring-summary-2026-05-14.md                            (this file)
```

Total new content: 6 manifests + scripts + 12 evidence files + 1 summary.

---

## Surprises

| Surface | Expected | Observed | Note |
|---|---|---|---|
| Mock provider behaviour | 5 × CREATE in empty mock tenant | 5 × CREATE | ✅ matches |
| Phase F email-match (live) | 5 × NOOP via orphan-email collision | 5 × NOOP, all keeper_uids match inventory | ✅ matches |
| Live wire `keeper_uid` format | bare numeric (per G2 footnote) | bare numeric | ✅ matches G2 finding |
| L063 in-the-wild | possible 1-2 race retries | 0 retries | ✅ no race; 5s inter-plan sleep was sufficient |
| Inter-MC scope leak | none | none | every live plan returned cleanly to MSP scope; no nested-switch error from `SwitchToMcCommand` |

**No surprises.** The G1+G2 wire (rename to `admin_bootstraps[]`, Phase F email-match diff, lazy CapabilityError on missing Commander, observable-state-only `keeper_uid` + `stashed_record_uid`) works end-to-end against all 5 MCs without modification.

The dispatch's pre-emptive renumbering option (skip 44 for the summary) is not needed — the simpler scheme (smokes at 41-45, summary at 46) is what's used here.

---

## GO/HOLD for G4

**GO.**

G4 is now unblocked. The expected G4 sequence:

1. Execute `demo/msp-lab/scripts/teardown-orphan-invites.sh` (LIVE). Expected: 5 orphans deleted across 5 MCs, no failures.
2. Re-plan each of the 5 bootstrap manifests live. Expected shift: NOOP → CREATE (orphan no longer occupies the email, so the diff sees an empty match and emits CREATE).
3. Apply each of the 5 bootstrap manifests live (one at a time, with the standard 5s inter-call sleep). Expected: 5 × `CreateEnterpriseUserCommand` execute, each returning a `record_uid` (stashed in the MSP admin vault) and a freshly-provisioned `keeper_uid`.
4. Re-plan each manifest a second time post-apply. Expected: NOOP (idempotency proof — the new active user now matches by email, same as the orphans did pre-teardown).
5. Re-plan each `02-mc-admin-roles/<slug>.yaml` manifest. Expected: the user row inside the role-attach manifest goes from CREATE-with-keeper_uid=null (current G3 state, because the post-bootstrap user is the email match) to an UPDATE adding the "Keeper Administrator" role to the now-active admin (Phase F email-match resolves the user identity across both families).

---

## NOT done by this dispatch (per constraints)

- INDEX.md row updates for 39–46 (parallel subagent L is updating rows 34–38; parent will sequence the 39+ update in a follow-up).
- Live execution of `teardown-orphan-invites.sh` (G4).
- Live apply of any of the 5 new manifests (G4).
- Touching `01-mc-admin-users/` (preserved as reference of the rejected email-invite path).
- Touching `02-mc-admin-roles/` (correct as-is; they'll resolve via Phase F email-match after G4).

---

## Commit reference

Single commit on `chore/initial-drop`, message:

```
demo/msp-lab: 01-mc-admin-bootstraps manifests + teardown helper (G3)
```

(See `git log` for the SHA after G3 lands.)
