# L073 — Onion-Layer Halts

## Context

The G4 teardown dispatch (and G4-retry, G4-retry-retry) each set out to
delete 5 orphan invited users from the Keeper lab tenant. Each dispatch
landed a targeted patch that fixed the blocker it was given, only to expose
a new, deeper blocker — the classic onion-peeling anti-pattern under
recovery-dispatch pressure.

Layer 1 (evidence 55): `SwitchToMcCommand` cold-cache crash (`NoneType`).
Layer 2 (evidence 63): MC-scope mismatch (orphans live at MSP-parent scope).
Layer 3 (evidence 70): View-sparseness (`params.enterprise['users']` omits
invited-status users at every scope; `EnterpriseUserCommand --delete` cannot
find them).

Each dispatch lasted ~30-60 min to diagnose, patch, and verify. Three
dispatches consumed ~3h total on what was initially estimated as a 20-minute
fix.

## Trap

The default recovery behaviour is:
> "There's one bug. Fix it and re-run. If a new bug appears, fix that too."

This "one layer at a time" strategy hides the true cost. Each layer reveals
only itself; you cannot see layer N+1 until you've patched layer N and
re-run live. With infrastructure / API wire bugs, each "layer" may be on a
different architectural axis (scope vs. command-class vs. read-view), making
multi-layer diagnosis essentially invisible at the start.

## Lesson

**Set a max-onion-depth budget (3) at dispatch time. At depth-cap, pivot
strategy rather than digging another layer.**

Before committing to a recovery patch at depth ≥ 2:
1. Walk ALL three axes (scope / command-class / read-view) before
   recommending a structural fix.
2. Budget an explicit "investigation" phase (10-20 min, read-only) that
   validates the hypothesis against all axes before touching source.
3. If the investigation reveals the hypothesis is only partial, produce an
   Option matrix (Z's evidence 70 §"Two structurally different fixes") and
   escalate to the operator — do not improvise a fourth layer.

Depth budget = 3. At depth 3: HALT, write an Option matrix, hand back.

## Mechanism

Onion-layer bugs share a structural feature: the surface blocker (layer N)
prevents the true blocker (layer N+1) from ever being reached. Until layer N
is patched, layer N+1 is invisible even to careful code-reading. Each patch
is therefore locally correct but globally insufficient.

The depth cap forces a strategy pivot before the cumulative diagnosis cost
exceeds the value of the original fix. At depth 3 the code is complex enough
that a clean-rewrite approach (e.g., bypass the entire problem via a direct
RPC — Z's Option 1) is often cheaper than a fourth targeted patch.

## Examples

1. **G4 → G4-retry → G4-retry-retry** (evidence 49, 57, 65): Three
   successive teardown attempts on the same 5 orphan emails, each blocked
   by a different wire-level bug. Evidence 70 §"Root cause" names all three
   layers explicitly.

2. **Phase D authentication gap** (evidence 11 → 14): Pre-fix `discover_enterprise`
   failed for all 5 MCs with auth-routing gap (auth env vars didn't reach the
   subprocess). The fix (in-process `_run_enterprise_info_in_process`) was
   layer 1; the next layer (Phase E framing gap, 8 MSP-parent skip rows) was
   revealed only after the auth fix landed.

3. **L062 cold-cache crash** (evidence 55): The `SwitchToMcCommand` crash was
   layer 1 of what turned into a 3-layer investigation. The enterprise-warmup
   patch (L062) correctly fixed layer 1 but was only the first layer.

## Tripwire / Test

Process-level: the dispatch template for any recovery dispatch should
include an explicit `ONION_DEPTH=1` counter in the dispatch preamble.
On each retry-due-to-new-blocker, increment. If `ONION_DEPTH >= 3`, the
dispatch MUST halt and produce an Option matrix.

Code-level: a regression test for the teardown helper should mock ALL three
axes (scope, command-class, read-view) in a single test fixture rather than
testing each independently. If a fix for axis N doesn't pass a mock of axis
N+1, the fix is incomplete.

## Cross-refs

- Evidence: 49 (G4 layer 1), 55 (G4 blocker summary), 57 (G4-retry layer 2),
  63 (G4-retry blocker summary), 65 (G4-retry-retry layer 3), 70 (third-layer RCA)
- Commits: `4d164e1` (L062 warmup patch — fixes layer 1), `fa641f7` (scope
  envelope removal — fixes layer 2 partially)
- Related lessons: L074 (read-view vs. write-view axes), L079 (when to pivot
  to the proper fix)
- Handoff doc §5.T (Sibling-T wave plan) for this lesson's dispatch context

## Codification status

[DRAFT — Sibling-T 2026-05-14] → [REVIEW — Parent] → [CODIFIED]
