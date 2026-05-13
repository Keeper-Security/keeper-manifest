# L074 — Read-Cross-Scope ≠ Write-Owning-Scope

## Context

Z's G4-retry-retry dispatch (evidence 70) surfaced a three-axis model for
Commander wire bugs:

- **Scope axis**: which enterprise tenant the RPC targets
  (MSP-parent vs. MC-N).
- **Command-class axis**: which command object is used
  (`EnterpriseInfoCommand` vs. `EnterpriseUserCommand` vs. raw
  `api.communicate`).
- **View axis**: which in-process data feeds identity resolution
  (`params.enterprise['users']` vs. JSON output of
  `enterprise-info -u --format json`).

The teardown helper was fixed twice on the scope axis without realising
the actual failure was on the view axis. The repair loop only ended when
evidence 67's scope-walking diagnostic proved that all 6 scopes returned
the same sparse view.

## Trap

The default assumption when a lookup fails is:
> "We're querying from the wrong scope. Switch scope."

This is the scope-axis trap. It conflates "the user should be accessible
from SOME scope" with "this COMMAND can find the user at the scope you
think it can." The two are independent.

Commander's `EnterpriseUserCommand --delete` uses `params.enterprise['users']`
(the View-B in-memory dict populated by `query_enterprise`). The plan-path's
`discover_enterprise` uses `enterprise-info -u --format json` (View-A, a fresh
server-side RPC). Both operate against the same tenant, but View B omits
invited-status users.

A "scope mismatch" diagnosis is necessary but not sufficient. The correct
diagnosis requires walking all three axes.

## Lesson

**Before recommending a structural patch for a "not found" wire failure,
walk all three axes (scope / command-class / view) explicitly, in that order.**

Step 1 — Scope axis: Is the session in the right enterprise context?
Step 2 — Command-class axis: Does the command in use accept this user
  lifecycle state (invited / active / locked)?
Step 3 — View axis: Does the data source the command uses to resolve
  identity (dict vs. JSON RPC) include this user lifecycle state?

If any axis is wrong, the patch MUST address that axis. Patching one axis
while leaving another wrong produces a new blocker at the next dispatch.

The generalization: for any "entity not found" failure in Commander, read
paths and write paths may use different identity-resolution views. Always
verify which view the write command uses before concluding the read can
see the entity.

## Mechanism

Commander's enterprise model has multiple coexisting views of the user list.
`params.enterprise` is a session-local cache populated by `query_enterprise`
at login time. For an MSP admin session, this cache may be intentionally
sparse (only accepted users, not invited-status users) for performance or
permission-model reasons.

`EnterpriseInfoCommand --format json` bypasses the local cache and issues a
fresh server-side query that returns the full user list including
invited-status rows. This is how `discover_enterprise` (the plan-path
provider) sees the orphans. But `EnterpriseUserCommand --delete` consults
`params.enterprise['users']` exclusively.

This view asymmetry means the SAME session can correctly discover an entity
for plan-time diff and then fail to delete it during apply. It is not a
bug in scope management — it is a fundamental design characteristic of
Commander's identity-resolution model.

## Examples

1. **Orphan invite teardown failure** (evidence 57 → 70): Plan path sees
   5 invited admins via View-A. Delete path cannot find them via View-B.
   Two scope-axis patches (add SwitchToMc; remove SwitchToMc) both failed
   because the view axis was the actual blocker.

2. **Phase E framing gap** (evidence 18 → 19): `discover_enterprise` ran at
   MSP-parent scope (View-A from MSP scope) and reported skip rows because
   the MC-scoped users weren't in the MSP-parent user list. Once
   `discover_enterprise_for_target_mc` was introduced to query within MC
   scope (axis: scope + command-class), the false CREATE rows disappeared.

3. **Phase D auth-routing gap** (evidence 11): `_run_enterprise_info_cmd`
   shelled out to a subprocess that didn't inherit KSM env vars — a
   command-class axis failure (subprocess vs. in-process). Fix: replace
   the subprocess call with an in-process invocation.

## Tripwire / Test

For any new Commander write operation that needs to resolve an entity by
email/name:
- Document which view the command uses (dict, JSON RPC, or other).
- Add a test fixture that seeds the entity in the plan-path view (View-A)
  but NOT in the command's identity-resolution view (View-B), and asserts
  that the command raises a clear error rather than silently skipping.

For teardown_orphans_rpc.py specifically: the new helper bypasses
`EnterpriseUserCommand` entirely and calls `enterprise_user_delete` RPC
directly using the `enterprise_user_id` from View-A. This closes the
view-axis gap permanently.

## Cross-refs

- Evidence: 63 (G4-retry Phase B blocker — scope hypothesis), 67 (scope-walking
  diagnostic — view axis proof), 70 (three-axis RCA)
- Commit: `fa641f7` (scope envelope removal — correct on scope axis,
  insufficient for view axis)
- Related lessons: L073 (onion-layer halts), L079 (hack vs. proper fix)
- Z's evidence 70 §"Lessons learned (proposed L076 candidate)" — note this was
  Z's internal numbering; the canonical lesson is L074 here

## Codification status

[DRAFT — Sibling-T 2026-05-14] → [REVIEW — Parent] → [CODIFIED]
