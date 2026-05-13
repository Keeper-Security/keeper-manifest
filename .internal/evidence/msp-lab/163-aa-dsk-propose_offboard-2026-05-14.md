# 163 — `dsk.propose_offboard` interpretation

**Tool**: `dsk.propose_offboard` (propose; cascading). **Args**: `principal_uid="p.alice"`. **Status**: green.

`propose_offboard` is `propose_revoke` plus a terminal `disable_principal` step. The plan first revokes every grant the principal holds (here a single revoke on `rec.db.prod`), then issues a `disable_principal` op. This is the **NHI/leaver workflow** in declarative form — equivalent to the SCIM deprovision path but emitted as a reviewable plan with an audit receipt, *before* it touches Keeper state. The output is what an agent should produce when an HR system fires an "employee_terminated" event: propose, return receipt, hand off to human for `keeper-manifest apply` once approved.
