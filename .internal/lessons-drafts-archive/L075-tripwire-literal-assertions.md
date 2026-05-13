# L075 — Test Assertions on Doc-State Literals (Tripwires)

## Context

The `x-keeper-live-proof.status` field in each JSON Schema file documents
the current evidence level for that family's Commander provider. Values like
`"plan-only-live"`, `"partial-live"`, and `"live-proven"` encode real
operational history.

Y's tripwire test for `msp-environment.v1` (`tests/test_msp_environment_p0.py::
test_msp_schema_loads`) asserts the literal value of this field. Sibling-T
mirrored this for `keeper-enterprise.v1` and `msp-target-admin-bootstrap.v1`.

The problem this solves: without the tripwire, a schema update that bumps
the status field is indistinguishable from a regression that silently downgrades
it. A reviewer reading `git diff` would see the status change but have no
automated gate that required a conscious decision.

## Trap

Schema fields that document evidence state are often treated as comments —
informational, low-risk, low-review-bar. The natural default is:
> "Schema metadata isn't tested. It's documentation, not contract."

This creates a blind spot: any future dispatch or subagent that touches the
schema file could change the status field (intentionally or accidentally)
without the test suite catching it.

A second trap: the test asserts the field exists but does a `pytest.approx`
or `in` check on a substring, which passes for any status value. This hides
deliberate downgrades.

## Lesson

**Tests that lock schema/doc string literals must be TRIPWIRES — exact
equality assertions on the literal string, with a comment that names the
codifying subagent, date, and reason the literal was set.**

The tripwire pattern (from Y's template, generalized):

```python
def test_my_schema_loads() -> None:
    blob = load_schema_for_family("family.v1")
    proof = blob.get("x-keeper-live-proof")
    assert isinstance(proof, dict)
    # x-keeper-live-proof.status tripwire: set to "partial-live" by Sibling-T (2026-05-14)
    # because keeper-enterprise.v1 has live CREATE (5/5 invites) but no live UPDATE apply.
    # Update this literal only when the evidence level deliberately advances.
    assert proof.get("status") == "partial-live"
```

Key properties:
1. **Exact equality** (`==`), not substring or `in`.
2. **A comment on the same line** naming the agent/date/reason.
3. **Instruction to update deliberately** — "Update this literal only when…"

The comment is load-bearing: it tells the next agent WHY this assertion exists
and that updating it is a deliberate schema graduation, not a test fix.

## Mechanism

Tripwire tests are intentionally fragile in one dimension (the literal
must match exactly) and intentionally permissive in all others. Their job
is to fail loudly when a string changes, forcing a conscious decision by
the next reviewer rather than a silent passthrough.

The comment transforms the failure from "test broke, fix it" to "test
fired as designed — do you MEAN to advance this evidence level?" This
converts an automated gate into an operator-confirmation surface.

The same pattern applies to any doc-state literal:
- Schema `x-keeper-live-proof.status`
- CAPABILITY_STATUS.md family counts
- LLM_SCAFFOLD.md "N families" or "M tests passing" claims
- Any string in source whose correct value encodes a deliberate decision

## Examples

1. **`msp-environment.v1` tripwire** (Y, `73c2575`):
   `assert proof.get("status") == "live-proven"` — fires if the schema is
   downgraded from `live-proven` back to `partial-live`.

2. **`keeper-enterprise.v1` tripwire** (Sibling-T, this session):
   `assert proof.get("status") == "partial-live"` — fires when Sibling-D's
   Y₁ work bumps the evidence level (the test must be updated alongside
   the schema change).

3. **`msp-target-admin-bootstrap.v1` tripwire** (Sibling-T, this session):
   `assert proof.get("status") == "plan-only-live"` — the hardest lock;
   prevents accidental graduation while G4-retry is still blocked.

## Tripwire / Test

The meta-test: every new schema that receives an `x-keeper-live-proof.status`
field MUST have a corresponding tripwire test within the same PR/commit.
A CI check can enforce this: grep for `x-keeper-live-proof` in the schema
dir and compare against the list of tripwire test files.

Template tripwire boilerplate (copy-paste for new families):

```python
def test_{family_slug}_schema_marker_status() -> None:
    blob = load_schema_for_family("{family}.v{version}")
    proof = blob.get("x-keeper-live-proof")
    assert isinstance(proof, dict)
    # Tripwire: set to "{current_status}" by {codifying_agent} ({date}).
    # Reason: {one-line evidence summary}.
    # Update this literal when evidence level deliberately advances.
    assert proof.get("status") == "{current_status}"
```

## Cross-refs

- Tests: `tests/test_msp_environment_p0.py` (Y's template), `tests/test_keeper_enterprise_schema_tripwire.py` (Sibling-T), `tests/test_msp_target_admin_bootstrap_schema_tripwire.py` (Sibling-T)
- Commit `73c2575` (reconcile x-keeper-live-proof markers — the bump that Y's tripwire locked)
- Commit `b5698f3` (bump x-keeper-live-proof status tripwires after T's 73c2575)
- Related lessons: L076 (staging hygiene — tripwire tests must be updated in the
  same commit as schema status bumps)

## Codification status

[DRAFT — Sibling-T 2026-05-14] → [REVIEW — Parent] → [CODIFIED]
