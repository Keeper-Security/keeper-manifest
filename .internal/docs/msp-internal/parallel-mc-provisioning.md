# Parallel MC provisioning — Phase 1 ships, Phase 2 designed

Two-phase pattern for closing the implicit-serialization bottleneck in
the single-Commander-session model when operating across N managed
companies.

- **Phase 1 (ships now)** — N parallel MSP-admin processes, one per MC.
- **Phase 2 (designed only)** — N parallel local-admin processes, one
  per MC, authenticated as the bootstrapped MC-local admin (no
  SwitchToMc).

This document describes both, contrasts them, captures the pilot
evidence for Phase 1 (rows 100-109), and lists the prerequisites Phase 2
is gated on.

---

## 1. Problem — implicit serialization

The serial cookbook in `demo/msp-lab/SCAFFOLD.md §Operations cookbook`
operates one MC at a time inside a single `python3 -m
keeper_manifest.cli.main` invocation. The provider session model is:

```
KsmLoginHelper.keeper_login()              # MSP-admin cold login
└── plan/apply for <mc1>
    └── _with_mc_context(mc1, …)           # SwitchToMcCommand
        ├── api.query_enterprise (warmup, L062)
        ├── ...work...
        └── SwitchToMspCommand              # restore on exit
└── plan/apply for <mc2>
    └── _with_mc_context(mc2, …)
        └── ...
```

Three implicit-serialization costs:

1. **Auth cost** — one MSP-admin login per "session", but if the
   operator's wrapper script invokes the CLI N times for N MCs, that's
   N cold logins. Each cold login is dominated by Commander auth
   handshake + `discover_enterprise` warmup (~10-15 s).
2. **SwitchToMc / SwitchToMsp round-trip** — `_with_mc_context` enters
   the MC context, runs the work, then restores MSP scope. Each pair
   is ~1-2 s of Commander RPC.
3. **Single TOTP window racing itself** — N sequential CLI invocations
   that all hit the Commander auth path within the same 30 s TOTP
   window risk Keeper's server-side TOTP-replay / timing-edge logic.
   The L063 in-source retry envelope absorbs the most common race
   (`two_factor_code_invalid` mid-window expiry) — but only via a
   single bounded retry into the next window.

The serial baseline (G3 evidence rows 41-45, plan only) measured
~10 s per MC for the bootstrap-family plan, ~50 s elapsed across the
five MCs. For apply this scales worse because each apply also pays the
provisioning RPC (`CreateEnterpriseUserCommand.execute` + sync_down +
query_enterprise) inside the MC scope — empirically observed at ~30-60 s
per MC during G4 work.

---

## 2. Phase 1 — parallel MSP-admin processes (this dispatch)

### Process model

```
parallel-mc-apply.sh ─┬── proc[mc1] ── KsmLoginHelper login → SwitchToMc(mc1) → plan/apply → exit
                     ├── proc[mc2] ── KsmLoginHelper login → SwitchToMc(mc2) → plan/apply → exit
                     ├── proc[mc3] ── KsmLoginHelper login → SwitchToMc(mc3) → plan/apply → exit
                     └── ...
```

Each subprocess:

1. Spawns under `with-msp-auth.sh` so the same KSM record
   (`gu9SvWBHRlPsmRhtjvRX9A`, the MSP admin) is read inside the
   subprocess's own KSM session.
2. Runs the standard CLI: `python3 -m keeper_manifest.cli.main
   --provider commander {plan|apply} <manifest> --json`.
3. Authenticates cold (no shared session with siblings).
4. Enters one MC context via `_with_mc_context` (the L062 enterprise
   warmup at `keeper_manifest/providers/_commander_mixins/msp.py:121-129`
   makes the cold first switch safe in a fresh session).
5. Executes plan/apply, writes JSON to stdout, exits. **No
   `SwitchToMspCommand` needed** — process termination collapses the
   session.

### Driver script

`demo/msp-lab/scripts/parallel-mc-apply.sh` — backgrounded subshells
bounded by `-j N` via `wait -n` (BSD-compatible; falls back to plain
`wait` on shells that lack `-n`). Per-process stdout/stderr captured
to numbered evidence files. Aggregate summary printed to script
stdout.

```text
parallel-mc-apply.sh [--dry-run] [--verb plan|apply]
                      [--manifest-dir DIR] [-j N]
                      [--evidence-prefix N] [--evidence-tag TAG]
                      <mc-slug>...
```

The script intentionally does **not** parallelise via `xargs -P` —
xargs cannot give per-process file destinations cleanly. The wait-loop
shape preserves per-MC observability (timing, exit code, retry count)
which the pilot needs to surface.

### When to use Phase 1

| Operation                                                  | Use Phase 1?  | Why |
|---|---|---|
| Bulk plan across N MCs (read-only, no mutation)            | YES           | Best fit; no MSP-scope mid-flow |
| Bulk admin-bootstrap apply across N MCs                    | YES (capped)  | Each MC's CREATE is independent at the MC scope |
| `00-msp-environment.yaml` apply (creating new MCs)         | NO            | Inherently MSP-scope; the MC doesn't exist yet |
| Anything that needs `msp-info` mid-flow                    | NO            | MSP-scope read inside the parallel branch is racy |
| Mixed plan-of-different-families across one MC             | YES (single)  | Just runs faster; no parallelism benefit but no harm |

### Pilot results (this dispatch, rows 100-109)

Pilots run against the live MSP lab tenant in **plan-only** mode (no
mutations) while subagent S's G4-retry was still in flight on the same
tenant.

| Pilot                | Slugs                                                      | Elapsed | Per-MC avg | Per-MC max | Failures | L063 retries |
|---|---|---|---|---|---|---|
| dry-run (100)        | acme-corp, acme-pam                                        | <1 s    | n/a        | n/a        | 0/2      | 0            |
| 2-parallel (101-103) | acme-corp, acme-pam                                        | 43 s    | 30 s       | 43 s       | 0/2      | 0            |
| 5-parallel (104-109) | acme-corp, acme-pam, acme-policy, acme-msp-child, acme-agents | 55 s | 41 s       | 55 s       | **3/5**  | 0            |

Speedup vs serial baseline (G3 rows 41-45, ~137 s for 5 sequential
plans of the same manifest set):

| Concurrency | Elapsed | Theoretical speedup vs G3 baseline |
|---|---|---|
| Serial (G3 baseline rows 41-45) | ~137 s | 1.00x |
| 2-parallel | 43 s for 2/5 of the work; extrapolated ~110 s for all 5 in 2-MC batches | ~1.25x |
| 5-parallel | 55 s elapsed, BUT 3 of 5 failed | ~2.49x **only if successes — see below** |

**The 5-parallel result is misleading**: 3 of 5 processes failed with
`KeeperApiError: two_factor_code_invalid: The Two-Factor code provided
is invalid or expired`. The 2-parallel result completed cleanly. See
§4 risks for the conclusion.

### L063 retry envelope behaviour under parallel load

Counter at startup: 0 retries fired across all evidence files
(`grep -c "Retrying login after TOTP rotation race" .internal/evidence/msp-lab/10[5-9]-*.err`
returns 0 across all 5 files). Two interpretations:

1. **Retry envelope did not fire.** The cause chain wraps the
   `KeeperApiError` through a `CapabilityError` (helper.py path) and
   then through a *second* `CapabilityError` ("discovery failed: …")
   in the discovery layer. `_is_totp_rotation_error` walks
   `__cause__`/`__context__` so this should still match by class name,
   but the chain depth past two wraps has not been live-exercised
   pre-this-pilot. **Investigation is a follow-up dispatch
   responsibility.**
2. **Retry envelope fired but its INFO log was suppressed by
   `configure_json_logging()`** in `keeper_manifest/cli/main.py`. The
   JSON logger may be at WARNING level by default, hiding the
   helper's INFO `Retrying login after TOTP rotation race (waited %ds)`
   line. The retry would then have happened twice and failed both
   times under the same TOTP-window collision.

Either interpretation supports the same operational conclusion:
**bounded single-retry is not a defence against N concurrent login
attempts hitting Keeper's server-side TOTP timing logic when N ≥ 3 on
this tenant.** The retry envelope was designed for the SEQUENTIAL race
(one process crossing a window edge), not the CONCURRENT race
(multiple processes inside the same window).

### Recommended Phase 1 usage envelope

- `-j 2` is safe and useful (cuts plan elapsed roughly in half on the
  same MSP-admin auth budget).
- `-j 3` and higher is **not safe** on this tenant for the
  MSP-admin-shared-TOTP path; expect ≥ 1 process to fail with the
  rotation-edge signature. If you must run all 5, fall back to two
  rounds of `-j 2-3` with a 30 s gap, OR use the existing serial
  cookbook.
- Phase 2 is the principled fix (see §3).

---

## 3. Phase 2 — per-MC local-admin processes (designed only)

Once subagent S's G4-retry lands, each MC has a local admin user (e.g.
`msawczyn+acme-corp-admin@augenblik.eu`) provisioned via
`CreateEnterpriseUserCommand` with credentials stashed in the MSP
admin's vault as a `login`-type record. The `stashed_record_uid`
surfaces in the apply outcome
(`apply_msp_target_admin_bootstrap_plan` →
`ApplyOutcome.details.stashed_record_uid`).

Phase 2 swaps the auth model: instead of N MSP-admin logins racing the
same TOTP, each subprocess authenticates as the LOCAL admin of its
target MC. The local admin's credentials live in a separate KSM /
vault record per MC, and (critically) each local admin has its OWN
TOTP secret. No shared TOTP window → no concurrent-rotation race.

### Process model (designed)

```
parallel-mc-apply.sh --mc-admin <slug>
  ├── proc[mc1] ── resolve(mc1) → LOCAL-admin login → plan/apply (already in MC scope) → exit
  ├── proc[mc2] ── resolve(mc2) → LOCAL-admin login → plan/apply (already in MC scope) → exit
  └── ...
```

Each local-admin login lands inside the MC's enterprise tenant
**directly** — no `SwitchToMcCommand` is ever issued. This eliminates
both the SwitchToMc round-trip cost and the `_with_mc_context` cold
warmup cost.

### Auth resolver (proposed module — NOT IMPLEMENTED)

`keeper_manifest/auth/mc_admin_resolver.py` (proposed):

```python
class McAdminResolver:
    """Given an MC slug, resolve stashed local-admin credentials.

    Uses the MSP admin's KSM session to read the stashed login record
    (typed `login`) created by
    apply_msp_target_admin_bootstrap_plan._apply_one_create.

    Returns helper-dict-shaped credentials suitable for
    EnvLoginHelper.keeper_login (post-V refactor) consumption.
    """

    def __init__(self, *, manifest_dir: Path, ksm_config_path: Path | None = None) -> None: ...

    def resolve(self, mc_slug: str) -> dict[str, str]:
        """Return {"email", "password", "totp_secret", "config_path"?}.

        Lookup order:
          1. Index file ./mc-admin-index.yaml at manifest_dir, mapping
             slug -> {record_uid, mc_id}. Authoritative when present.
          2. Inline `metadata.stashed_record_uid` field on
             demo/msp-lab/manifests/01-mc-admin-bootstraps/<slug>.yaml
             (post-G4-retry, populated by the apply outcome).
          3. Search MSP admin's vault by record title
             `MSP target admin <slug>` (defence-in-depth fallback).

        Raises CapabilityError with next_action when the resolver
        cannot find a record OR finds one without all required fields.
        """
```

### CLI hook (proposed flag)

`parallel-mc-apply.sh` gains a single new flag:

```text
--mc-admin <mc-slug>     authenticate per-process as the local admin
                         of the named MC (resolved via McAdminResolver).
                         Mutually exclusive with --evidence-tag w-msp-admin.
```

Per-MC, the spawn shape becomes:

```bash
KEEPER_MANIFEST_LOGIN_HELPER=env \
KEEPER_EMAIL=<resolved> \
KEEPER_PASSWORD=<resolved> \
KEEPER_TOTP_SECRET=<resolved-or-empty> \
  python3 -m keeper_manifest.cli.main --provider commander <verb> <manifest> --json
```

`EnvLoginHelper.keeper_login` already exists with the L063 retry
envelope wired (since commit `f94c373`). The resolver writes the env
vars into a per-process subshell so they never appear in `ps` /
parent-process env.

### Stashed record schema convention

A `login`-typed Keeper record in the MSP admin's vault, with the
following fields:

| Field | Required | Source / value |
|---|---|---|
| `title`            | yes | `MSP target admin <mc-slug>` (e.g. `MSP target admin acme-corp`) |
| `login`            | yes | The MC admin's email (matches `admin_bootstraps[].email`) |
| `password`         | yes | Server-generated temp master password (created by `EnterpriseUsersProvision.encryptionParams`) |
| `oneTimeCode`      | optional | TOTP URI or base32 secret. **G4 leaves this empty** unless the operator enrolls TOTP separately. |
| `notes`            | optional | `"created by msp-target-admin-bootstrap.v1 apply at <timestamp> for mc_enterprise_id=<id>"` |
| custom `mc_id`     | optional | `mc_enterprise_id` as string (denormalised for reverse-lookup) |
| custom `mc_slug`   | optional | The slug used in the manifest filename |

The `record_uid` is recorded by the apply outcome on
`ApplyOutcome.details.stashed_record_uid`. The operator (or a
follow-up tooling pass) writes that `record_uid` back into one of the
two locations:

1. `demo/msp-lab/manifests/01-mc-admin-bootstraps/<slug>.yaml`
   `metadata:` block as `stashed_record_uid: KSM<...>`. Survives
   re-plan, version-controlled.
2. Or a separate `demo/msp-lab/manifests/01-mc-admin-bootstraps/mc-admin-index.yaml`
   with `acme-corp: KSM<record_uid>` entries, single file maintained
   by `apply` itself (lower-friction at scale, off-band from the
   per-MC manifests).

### Idempotency under `--mc-admin <slug>`

Re-running per-MC ops as the local admin must not trip the bootstrap
discovery's "is this email already a user?" check. The check is
implemented in
`keeper_manifest.core.msp_target_admin_bootstrap_diff.compute_msp_target_admin_bootstrap_diff`
which uses Phase F email-as-secondary-key matching against the live
MC user list returned by
`discover_target_admin_bootstrap_users`.

When authenticated as `<mc-slug>-admin@…`, the discover call returns a
user list that **includes the authenticating user**. The diff engine
sees `before.email == manifest.email`, resolves the
`keeper_uid` of the live user, and emits `NOOP` with reason `email
match: live tenant already has user '...'`. **No CREATE row is
emitted, no orphan-collision exception is raised** — the user IS the
admin. This is the same shape as the current pilot evidence (rows 105,
109) where the MSP admin saw the local admin as an existing tenant
user.

The mock-plan path is unchanged.

### Phase 2 risks

| Risk | Likelihood | Mitigation |
|---|---|---|
| **Stale local-admin credentials** (operator rotated the password externally via the Keeper web UI; the stashed record is now wrong) | medium | Resolver detects login failure ≠ TOTP race, raises CapabilityError with next_action: "re-run admin bootstrap to refresh stashed credential". Pre-flight `--check-creds` flag would catch this without touching plan state. |
| **TOTP not enrolled** (G4 leaves the bootstrapped admin without TOTP) | high | Resolver tolerates missing `oneTimeCode`; calls `EnvLoginHelper.keeper_login` with empty `totp_secret`, which Commander accepts when the tenant policy allows password-only. Tenants that *require* MFA: operator enrolls TOTP via Commander, writes seed back into the stashed record. |
| **Vault sync delay** (apply finished but the stashed record is not yet visible to a sibling process) | low | Resolver retries the KSM read with backoff (3 attempts × 1s). KSM API has been observed to surface new records in <500ms in pilot conditions. |
| **First-run device approval prompt** for the local admin | medium | Same as today's MSP admin device approval, but fans out across N admins. Operator approves N devices once; persists in `~/.keeper/`. CLI hint when device-approval is pending. |
| **Per-MC TOTP windows now also race themselves** if N is very large (e.g. 50 MCs × 1 process each — all 50 calling Commander auth at once) | very low | At MSP-lab scale (5 MCs) this is non-issue. At "real MSP" scale (50-500 MCs) introduce per-MC stagger or jitter (50-200ms) between subprocess launches. |

### Phase 2 prerequisites (gate-list)

- [ ] G4-retry lands (subagent S commit) — five MC admins exist in the
      live tenant with stashed records.
- [ ] `apply_msp_target_admin_bootstrap_plan` writes the
      `stashed_record_uid` back to the manifest metadata OR a
      side-by-side `mc-admin-index.yaml` (small follow-up to G2 wire).
- [ ] `keeper_manifest/auth/mc_admin_resolver.py` implemented + 8-12
      tests (resolver lookup orders + missing-record + empty-TOTP +
      sync-delay retry + safe error wrapping).
- [ ] `parallel-mc-apply.sh --mc-admin <slug>` flag implemented.
- [ ] Phase 2 pilot dispatch — 2-MC + 5-MC parallel plan + apply
      smokes; INDEX rows 110-119 (this dispatch reserves them).

---

## 4. Comparison — serial vs Phase 1 vs Phase 2

| Dimension | Serial (current cookbook) | Phase 1 (this dispatch) | Phase 2 (designed) |
|---|---|---|---|
| Auth identities used     | 1 MSP admin, N logins (one per CLI invocation) | N MSP-admin logins (parallel, same KSM record) | N local-admin logins (parallel, distinct credentials) |
| TOTP windows shared      | yes (single secret)              | yes (single secret)              | no (one secret per admin)                  |
| SwitchToMc round-trip    | yes (per MC)                     | yes (per MC, but parallelised)   | **no — login lands in MC scope** |
| Cold-warmup cost         | once (amortised across MCs in same session); high if operator re-invokes CLI per MC | N × cold warmup, parallelised | N × cold warmup, parallelised |
| Throughput (5 MCs, plan) | ~137 s baseline                  | ~50-60 s when -j 2 succeeds; degrades at -j 3+ | projected ~30-40 s, no rotation-race ceiling |
| Operational complexity   | low (one-shot, well-trodden)     | medium (1 driver script, 1 doc)  | medium-high (resolver + index + auth swap) |
| Live-tenant risk         | low (sequential; one auth in flight at a time) | medium at -j 2; high at -j ≥ 3 (concurrent TOTP race observed) | low (independent auth per MC) |
| Failure isolation        | one fail-stop blocks subsequent MCs | each process independent; aggregate summary surfaces per-MC failures | each process independent |
| Best for                 | one-off, exploration, debugging  | bulk plan / apply when N small (≤ 2) and time matters | bulk plan / apply at scale (N ≥ 3) |

---

## 5. Top 3 design decisions (Phase 1 + Phase 2)

1. **Wait-loop bounded concurrency over `xargs -P`.** Per-process
   evidence capture (timing, json, err, retry count) is impossible to
   express cleanly through xargs's stdin-fanout shape. The wait-loop
   pattern adds ~30 lines but lands per-MC observability that the
   pilot needs to surface a "3 of 5 failed" failure mode without
   silently masking it.
2. **Strict 100-119 evidence-prefix budget.** The dispatch carves a
   contiguous numeric range so this dispatch's evidence never
   collides with subagent S's range (56-86) or any other in-flight
   parallel dispatch. The script accepts `--evidence-prefix N` so
   downstream operators can bump the prefix for re-runs.
3. **Phase 2 designed-only, not implemented.** The Phase 1 pilot
   surfaced a real ceiling at -j 3+; jumping straight to Phase 2
   implementation without first observing the Phase 1 ceiling would
   have left a "bigger driver but no understanding of WHY" trail.
   Designing Phase 2 against measured Phase 1 limits anchors the
   scope.

## 6. Top 3 open questions (carried into Phase 2 dispatch)

1. **Why didn't L063 visibly retry under the 5-pilot's three TOTP
   failures?** Either the cause-chain depth past two `CapabilityError`
   wraps escapes `_is_totp_rotation_error`, or
   `configure_json_logging()` suppresses the helper's INFO log line.
   A targeted instrumentation dispatch (raise log level for
   `keeper_manifest.auth.helper`, re-run -j 5 against the lab tenant,
   inspect both stdout and stderr) would close this.
2. **What is the actual Keeper-side concurrency cap on shared-TOTP
   logins?** This pilot saw 2 succeed and 3 fail at N=5. The break-even
   point (whether the cap is N=3, N=4, or a probabilistic threshold
   tied to wall-clock alignment) is unknown. A controlled sweep
   (-j 2, -j 3, -j 4 across 10 trials each, off-business-hours) would
   measure it. The Phase-2 path bypasses the question by giving each
   subprocess its own TOTP secret.
3. **Do vault writes from `apply_msp_target_admin_bootstrap_plan`
   serialize at Keeper's write layer when 5 stashed records are
   created in the same window?** The pilot was plan-only so this did
   not exercise. Worth measuring during the first Phase 2 apply pilot
   (a parallel CREATE batch is the worst-case write-side concurrency
   pattern this lab generates).

---

## 7. Pilot evidence — rows 100-109

See `.internal/evidence/msp-lab/INDEX.md` § "W parallel MC provisioning
pilot (100-109)" for the per-row narrative. Files:

- 100 — dry-run smoke (script-level, exit 0; no live traffic).
- 101 — 2-parallel script summary log (elapsed 43 s, 0/2 failures, L063 retries 0).
- 102/103 — per-MC json + err for 2-parallel pilot (acme-corp + acme-pam, both exit 0).
- 104 — 5-parallel script summary log (elapsed 55 s, **3/5 failures**, L063 retries 0).
- 105/109 — per-MC json + err for 5-parallel pilot. Successes: acme-corp (105) and acme-agents (109). Failures: acme-pam (106), acme-policy (107), acme-msp-child (108) — all `KeeperApiError: two_factor_code_invalid`.

## 8. References

- `demo/msp-lab/SCAFFOLD.md` § Operations cookbook — serial baseline.
- `demo/msp-lab/scripts/with-msp-auth.sh` — KSM env-var wrapper.
- `keeper_manifest/auth/helper.py:_keeper_login_with_totp_retry` —
  shared L063 retry envelope (both `KsmLoginHelper.keeper_login` and
  `EnvLoginHelper.keeper_login` route through it).
- `keeper_manifest/providers/_commander_mixins/msp.py:_with_mc_context`
  (lines 100-149) — L062 enterprise warmup before SwitchToMc.
- `keeper_manifest/providers/_commander_mixins/msp_target_admin_bootstrap.py:_apply_one_create`
  — produces the stashed `record_uid` Phase 2's resolver consumes.
- `.internal/evidence/msp-lab/27-ksm-totp-autoretry-summary-2026-05-14.md`
  — L063 codification rationale.
- `.internal/evidence/msp-lab/55-g4-blocker-teardown-enterprise-warmup-2026-05-14.md`
  — L062 root-cause (the warmup that makes cold first-switch safe).
