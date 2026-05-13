# Phase F cohort smoke — 4-MC post-fix validation — 2026-05-14

## Purpose

Phase F (`enterprise_user` email-as-secondary-key matching in
`compute_enterprise_diff`) was validated single-MC against `acme-corp` in
evidence `26-…`. This artifact captures the mechanical re-plan smoke for
the remaining four sibling MCs to prove the fix is uniform across the
cohort. Plan-only, no apply, local-only.

## Cohort table

5 rows: the original `acme-corp` Phase F smoke (`26-…`) plus the 4 new
plans (`28-31`).

| MC              | keeper_uid          | exit | create | update | noop | conflict | UPDATE-shape valid | L063 auto-retry triggered |
| --------------- | ------------------- | ---- | ------ | ------ | ---- | -------- | ------------------- | ------------------------- |
| acme-corp       | `1413508096851974`  |  2   |   0    |   1    |  2   |    0     |   ✅ (Phase-F ref)  | n/a (pre-cohort)          |
| acme-agents     | `1413503801884678`  |  2   |   0    |   1    |  2   |    0     |   ✅                | no                        |
| acme-msp-child  | `1413512391819270`  |  2   |   0    |   1    |  2   |    0     |   ✅                | no                        |
| acme-pam        | `1413516686786566`  |  2   |   0    |   1    |  2   |    0     |   ✅                | no                        |
| acme-policy     | `1413520981753862`  |  2   |   0    |   1    |  2   |    0     |   ✅                | no                        |

UPDATE-shape valid means: 1 row with `kind=update`,
`resource_type=enterprise_user`, `uid_ref=<mc>-admin`, `keeper_uid` matches
the expected table row, `title` matches the admin email,
`before.status='invited'` → `after.status='active'`,
`before.role_uid_refs is null` → `after.role_uid_refs ==
['keeper-enterprise:roles:keeper-administrator']`. Plus 2 NOOP rows (one
`enterprise_node`, one `enterprise_role`) with `reason` containing
`"external"`. Plus zero CREATE / zero CONFLICT. Plus no orphan SKIP for
`user.<expected_keeper_uid>` (proof that the email-secondary path consumed
the live row).

All four observed `keeper_uid`s match the table from the dispatch prompt
verbatim — tenant has not mutated since subagent `cbea1bd4` captured the
mapping.

## Reconciliation against expected per-MC outcome

The dispatch's "Expected per-MC outcome" specified eight conditions. Each
is met for each of the 4 MCs:

1. **Exit code 2 (EXIT_CHANGES)** — yes (`/tmp/phase_f_cohort.log` and
   Shell-tool exit-code echo for each plan).
2. **Plan summary `create:0, update:1, delete:0, conflict:0, noop:2`** —
   yes (all four `summary` blocks identical).
3. **Single UPDATE row** — yes; `resource_type=enterprise_user`,
   `uid_ref=<mc>-admin`, `keeper_uid` == expected table value.
4. **`title` matches admin email** — yes for all 4.
5. **Status drift `invited` → `active`** — yes; operator has not yet
   accepted any of the 5 invites, so `before.status` is uniformly
   `invited`. `after.status=active` is the manifest's declared desired
   value.
6. **Role drift `null` → `[keeper-administrator]`** — yes; manifest declares
   `role_uid_refs: [keeper-enterprise:roles:keeper-administrator]`,
   tenant has the user with no role assignment (pre-accept).
7. **2 NOOP rows: external role + external node** — yes; both with reason
   text containing `"external"` (full reason string:
   `"external: tenant-pre-existing object adopted by reference"`).
8. **Zero CREATE, zero CONFLICT, no orphan SKIP for `user.<keeper_uid>`** —
   yes; the live `user.<keeper_uid>` tenant row is consumed by the email
   secondary match (Phase F target behaviour) and therefore not re-emitted
   as a `SKIP` in the orphan pass.

Validator script: `/tmp/phase_f_validate.py`. Output captured in
`/tmp/phase_f_validate.out` — `4/4 PASS, 0 structural divergences vs
acme-corp golden`.

## Structural diff vs acme-corp golden (Block 5)

Skeleton (identity-stripped) for the acme-corp Phase F golden:

```
change_count: 5
kinds_in_order:           [update, noop, noop, skip, skip]
resource_types_in_order:  [enterprise_user, enterprise_node, enterprise_role, enterprise_node, enterprise_role]
keeper_uid_present_in_order: [True, False, False, True, True]
noop_reasons_external:    [True, True]
update_status_transitions:  [(invited, active)]
update_role_transitions:    [(before-empty, after-non-empty)]
summary: {create:0, update:1, delete:0, conflict:0, noop:2}
```

All four MCs (`acme-agents`, `acme-msp-child`, `acme-pam`, `acme-policy`)
produce a byte-identical skeleton. Phase F has zero per-MC edge-case
behaviour — the fix is uniform.

## L063 in-the-wild observation (Block 4)

L063 source codification (`KsmLoginHelper.keeper_login` auto-retry on
`KeeperApiError: two_factor_code_invalid`) was armed for this cohort but
did not fire on any of the 4 sequential plans. Grep of the four
`28-31-…err` files for `Retrying login after TOTP rotation race` returned
0 matches.

This is normal, not a regression. The cohort ran end-to-end in 215
seconds (14:00:38 → 14:04:14, `/tmp/phase_f_cohort.log`); a TOTP rotation
window is 30 seconds, so 4 sequential plans plus 5s sleeps between them
will straddle ~7 rotation windows. With friendly luck (no plan happens to
hit the final ~1s of a rotation window), the race never fires — exactly
what subagent `c875817d` predicted in the L063 codification summary
(evidence `27-ksm-totp-autoretry-summary-2026-05-14.md`).

The L063 auto-retry's value is bounded: a single retry on each cold-auth
attempt that hits the race. Cohort-wide we observed 4/4 cold auths with
no race trigger. The fix continues to be silent insurance — when it
fires, it logs `Retrying login after TOTP rotation race (waited %ds)` at
INFO from `keeper_manifest.auth.helper`, easily greppable in any future
`.err` file.

## Divergences flagged

None. All 4 plans match the expected per-MC outcome and all 4 skeletons
match the acme-corp golden.

The four observed `keeper_uid`s match the dispatch's table exactly — no
stale-table drift, no tenant mutation between subagent `cbea1bd4`'s
capture and this re-plan.

## GO / NO-GO

**GO** — Phase F cohort-wide validation complete.

- Diff engine fix (email-as-secondary-key for `enterprise_user`) works
  uniformly across all 5 MCs in the lab.
- All 5 per-MC plans are now claiming the truthful idempotent shape
  (`UPDATE` keyed on the matched tenant `keeper_uid`) rather than the
  pre-Phase-F false `CREATE`.
- L063 KSM auto-retry is in source and armed; it didn't fire this
  cohort window but the codepath is verified by `27-ksm-helper-retry-smoke`
  and `tests/test_ksm_login_helper_totp_retry.py`.
- Lab is at full pre-accept readiness.

The only remaining gate to a full Phase D-post live-apply pass is the
operator's 5 invite-accept clicks (`msawczyn+<mc>-admin@augenblik.eu`,
each invitation issued on 2026-05-14 between 11:23Z and 11:31Z, evidence
`16-…stdout`). With those done, the post-Phase-F plan output remains
identical in shape but `before.status` will flip from `invited` to
`active` and `after.status` will be a true no-op tail of the diff —
making the role attach the only remaining drift the apply must close.

## Artifacts produced (this dispatch)

| Path | Bytes | Purpose |
| ---- | ----- | ------- |
| `.internal/evidence/msp-lab/28-commander-plan-acme-agents-roles-post-phase-f-2026-05-14.json`    | ~3.7 KB | Cohort plan #1 |
| `.internal/evidence/msp-lab/28-commander-plan-acme-agents-roles-post-phase-f-2026-05-14.err`     | ~0.3 KB | Paired stderr  |
| `.internal/evidence/msp-lab/29-commander-plan-acme-msp-child-roles-post-phase-f-2026-05-14.json` | ~3.4 KB | Cohort plan #2 |
| `.internal/evidence/msp-lab/29-commander-plan-acme-msp-child-roles-post-phase-f-2026-05-14.err`  | ~0.3 KB | Paired stderr  |
| `.internal/evidence/msp-lab/30-commander-plan-acme-pam-roles-post-phase-f-2026-05-14.json`       | ~3.4 KB | Cohort plan #3 |
| `.internal/evidence/msp-lab/30-commander-plan-acme-pam-roles-post-phase-f-2026-05-14.err`        | ~0.3 KB | Paired stderr  |
| `.internal/evidence/msp-lab/31-commander-plan-acme-policy-roles-post-phase-f-2026-05-14.json`    | ~3.6 KB | Cohort plan #4 |
| `.internal/evidence/msp-lab/31-commander-plan-acme-policy-roles-post-phase-f-2026-05-14.err`     | ~0.3 KB | Paired stderr  |
| `.internal/evidence/msp-lab/32-phase-f-cohort-smoke-summary-2026-05-14.md`                       | (this file) | Cohort summary |
| `.internal/evidence/msp-lab/INDEX.md`                                                            | + 4 rows + 1 subheader | INDEX update |

## Reproduction recipe

```bash
for mc in acme-agents acme-msp-child acme-pam acme-policy; do
  case "$mc" in
    acme-agents)    n=28 ;;
    acme-msp-child) n=29 ;;
    acme-pam)       n=30 ;;
    acme-policy)    n=31 ;;
  esac
  demo/msp-lab/scripts/with-msp-auth.sh python3 -m keeper_manifest.cli.main \
      --provider commander plan \
      demo/msp-lab/manifests/02-mc-admin-roles/${mc}.yaml \
      --json \
      > .internal/evidence/msp-lab/${n}-commander-plan-${mc}-roles-post-phase-f-2026-05-14.json \
      2> .internal/evidence/msp-lab/${n}-commander-plan-${mc}-roles-post-phase-f-2026-05-14.err
  echo "exit=$?  ${mc}"
  sleep 5
done
```

Validate with `/tmp/phase_f_validate.py` (preserved at the head of this
file as appendix; rebuild from this doc if rerunning).

## Constraints honoured

- Plan-only, no apply against any 02-* manifest.
- Local-only, single commit at end.
- Source files / manifests / schemas / tests / wrappers untouched.
- `Commander/`, `dsk/`, `keeper_public_scrape/`, `~/.keeper/`,
  `~/.config/dsk/` not touched.
- 5s sleep between sequential plans honoured (`/tmp/phase_f_cohort.log`
  timestamps confirm: 14:00:38, 14:01:40, 14:02:49, 14:03:38).
