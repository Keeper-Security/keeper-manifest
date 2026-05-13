# ADR 0001 — Bootstrap-only diff engine for `msp-target-admin-bootstrap.v1`

## Status

Accepted — 2026-05-15

## Context

The `msp-target-admin-bootstrap.v1` family creates target-MC admin users with
the bind-promote-subprocess pattern documented in
`docs/msp/target-admin-provisioning.md`, and (since 2026-05-15) enrols TOTP at
creation by default. The planner for this family emits exactly three plan
verbs: **CREATE** (admin doesn't exist), **NOOP** (admin exists with the
expected role binding), and **CONFLICT** (admin exists in a way that
contradicts the manifest, e.g. wrong node, missing role). It does **not**
emit **UPDATE**.

Concretely, when the demoview admin was found to lack a TOTP `oneTimeCode` on
the stash record this session, the diff engine could not detect or remediate
that gap — the user already existed, so the row planned as NOOP, and the
remediation had to run as a one-shot script
(`.internal/craig-review/scripts/remediate_demoview_totp.py`) outside the
planner. Future users will get TOTP at creation, but pre-existing users
(demoview, and any other admins provisioned before 2026-05-15) need this
out-of-band path until UPDATE-shaped server-state reconciliation lands.

## Decision

Keep the diff engine **bootstrap-only**. Remediation of existing-user
server-state drift (TOTP enrolment, role attach, MFA reset, email change,
device-token bind state) is out of scope for this family and is handled by
named one-shot scripts living under `.internal/craig-review/scripts/` (or the
equivalent operator-tooling location for a given tenant) until and unless a
second remediation use case forces a redesign.

The trade-off is deliberate: a CREATE/NOOP/CONFLICT planner is small,
auditable, and matches the operator mental model that this family is for
**bootstrapping** a brand-new admin, not for reconciling an existing one's
server-state. Adding UPDATE today would mean either (a) widening the family's
contract to read-modify-write the live tenant on every plan, which inflates
the blast radius of a misclick, or (b) adding a second verb-set just for
TOTP, which is feature-creep ahead of demonstrated demand.

## Consequences

### Positive

- Planner stays small, easy to audit, and easy to reason about during a
  customer-facing demo or operator review.
- Preserves the "don't UPDATE existing tenant users from a bootstrap
  manifest" invariant — bootstrap manifests cannot silently mutate live
  users on apply.
- One-shot remediation scripts are explicit: the operator knowingly chose to
  run a remediation, with named, reviewed code, separate from the manifest
  apply path. The audit trail is unambiguous.
- The bootstrap family stays idempotent in the easy direction (re-applying a
  manifest with no changes is always NOOP).

### Negative

- Drift between manifest intent and live tenant state for *existing* users is
  invisible to the planner — operators must know to reach for a remediation
  script.
- The remediation path is per-drift-shape: each new "kind of drift we want to
  fix" requires another one-shot script. This scales linearly until it
  doesn't, at which point the planner needs UPDATE.
- Operators have to trust a script outside the manifest contract for
  remediations, which weakens the "everything declarative" story for this
  specific family.

## When to revisit

Revisit this decision when **any** of the following is true:

- A second concrete remediation use case appears that wants planner support
  (role attach drift on an existing admin, email change, device-token rebind,
  MFA enrolment update via a different path, password rotation reconciled
  against tenant state, etc.). Two distinct one-shot scripts is the threshold
  — at that point the cost of growing the planner is likely lower than the
  cost of maintaining N divergent remediation tools.
- Customer demand: an operator group asks for `keeper-manifest plan` to show
  drift on existing admins. A specific named ask, not a hypothetical.
- Planner architecture work elsewhere makes UPDATE cheap to add — for
  example, if another family lands a generic read-modify-write differ that
  this family could plug into without bespoke wiring.
- Commander/KSM exposes an admin-on-behalf TOTP enrolment endpoint (today
  there is none — see "Commander API gap" in `docs/msp/target-admin-provisioning.md`).
  Once the seed-stash branch can become a server-side state with verifiable
  drift, the case for an UPDATE verb gets stronger.

## Reference implementation pattern (today)

`.internal/craig-review/scripts/remediate_demoview_totp.py` is the canonical
shape for one-shot remediations of this family:

- KSM bus auth via `keeper_manifest.auth.KsmLoginHelper` (no separate Commander
  config to maintain, no fresh device-approval gate).
- Idempotency check before write — read the target field, NOOP if it already
  carries the expected shape, only write the missing material.
- Evidence emission to a known operator-trail location
  (`.internal/craig-review/evidence/`) so re-runs are reviewable.
- Single-record scope — the script targets a named UID, not a query. Each new
  remediation gets its own named script rather than reusing a generic one.

Future remediation scripts in this family should follow that same shape until
the planner grows an UPDATE verb that makes them unnecessary.
