# L079 — Hack-vs-Proper-Fix Choice Criteria

## Context

The orphan-invite teardown problem generated two solution paths:
- **Hack (ZZ's approach)**: Re-email the invites with new `labadmin`-suffix
  addresses (`634753d`) so the bootstrap manifests plan as CREATE for new
  accounts. Fast (~20 min dispatch). Leaves 5 ghost rows in the tenant.
- **Proper fix (Sibling-T's approach)**: Build `teardown_orphans_rpc.py` that
  calls `enterprise_user_delete` RPC directly using `enterprise_user_id` from
  View-A JSON. Cleans the tenant fully. Takes ~2h (TDD + evidence).

Both paths unblock the Friday demo. The hack ships today; the proper fix
ships after ZZ's landing is confirmed.

A second example: L063 TOTP retry (commit `379cade`, `f94c373`): the single
bounded retry was itself a "proper fix" for the TOTP rotation race. The
hack would have been "sleep 35s before every login." The proper fix cost ~2h
of TDD; the hack would have cost 5 min but would degrade cold-start UX.

## Trap

The default under time pressure is:
> "Ship the hack now. Document the proper fix as a TODO. We'll do it later."

But this defers the cost rather than eliminating it. The hack:
1. Accumulates technical debt in the live tenant (ghost rows).
2. Leaves a documentation gap (anyone reading the tenant state sees 10
   ghost rows with no explanation).
3. Blocks future automation that expects a clean state (parallel apply
   paths must handle the ghost rows).
4. Creates a confusing evidence trail (the ZZ re-email commit and the
   teardown_orphans_rpc commit coexist without a clear "which path is
   active" marker).

The opposite trap: spend 2h on the proper fix when the demo is in 4h and
the hack is sufficient.

## Lesson

**Use the following criteria to choose between hack and proper fix:**

| Criterion | Hack | Proper Fix |
|-----------|------|------------|
| Time pressure | Demo in <4h; hack unblocks demo | Demo in >8h; proper fix has time |
| Tenant state | Ghost rows are acceptable (invisible to demo) | Tenant must be clean (live test, audit) |
| Future blast radius | Isolated to one helper script | Would affect production provider or shared module |
| Test coverage gap | Hack is not testable (shell script, live-tenant-only) | Proper fix has TDD path (unit tests with stubbed RPC) |
| Reversibility | Hack state (ghost rows) is reversible by the proper fix | Proper fix state is idempotent |
| Documentation burden | Hack MUST be documented prominently (gap + owner + ETA) | Proper fix documents itself via tests + evidence |

**When choosing hack**: document the gap explicitly in the hack's commit
message AND in the status doc, with an owner assigned and a gating condition
for the proper fix ("proper fix gated on ZZ landing").

**When choosing proper fix**: ship it via TDD — write the failing test
first, then the implementation. The TDD cycle is the documentation.

## Mechanism

The hack-vs-proper-fix decision is fundamentally a TIME × BLAST-RADIUS
trade-off. A hack with small blast radius (isolated to one script, one lab
tenant, documented gap) is rational when time is constrained. A hack with
large blast radius (shared module, production provider, affects all users
of the system) is almost never rational.

The documentation requirement for hacks is NOT optional. An undocumented
hack becomes permanent because no future reader knows it's a hack.

## Examples

1. **ZZ re-email hack** (`634753d`): New labadmin-suffix accounts unblock
   demo today. Ghost rows remain. Sibling-T's `teardown_orphans_rpc.py`
   is the proper fix, gated on ZZ landing. Documented in evidence 70 +
   this lessons file + status doc.

2. **L063 single retry** (`379cade`): Proper fix chosen. Blast radius is
   large (affects every Commander login in the system). TDD confirmed the
   semantics. The hack (unconditional sleep) would have been simpler but
   would degrade all logins, not just the racing ones.

3. **G4 warmup patch** (`4d164e1`): Hybrid — a targeted one-line proper
   fix that closed one layer cleanly. Not a hack (it didn't leave state
   debt), but it was "minimal" rather than "comprehensive" — it fixed layer
   1 while layer 2 (scope mismatch) and layer 3 (view sparseness) remained.
   The lesson: minimal proper fixes are fine; the trap is treating them as
   comprehensive.

## Tripwire / Test

For every hack commit:
```
# Commit message MUST contain:
"NOTE: hack — gap: <what is left undone>
 proper fix: <description or file path>
 gated on: <condition>
 owner: <sibling or parent>"
```

For the proper fix:
```
# Commit message MUST contain:
"fixes: <commit SHA of hack> gap
 evidence: <evidence file(s)>"
```

Code-level: `teardown_orphans_rpc.py` MUST have a unit test that asserts
it does NOT call `EnterpriseUserCommand` and DOES call `api.communicate`
with `command: 'enterprise_user_delete'`.

## Cross-refs

- Commits: `634753d` (ZZ re-email hack), `fa641f7` (scope envelope removal
  — correct partial fix), `379cade` (L063 proper fix)
- Evidence: 70 (Option 1 / Option 2 fix sketches)
- Related lessons: L073 (onion-layer halts — when to stop patching and
  accept the hack), L074 (read-view vs. write-view — the proper fix for
  the view-sparseness bug is the direct RPC)

## Codification status

[DRAFT — Sibling-T 2026-05-14] → [REVIEW — Parent] → [CODIFIED]
