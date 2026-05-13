# 161 — `dsk.propose_revoke` interpretation

**Tool**: `dsk.propose_revoke` (propose). **Args**: `principal_uid="p.bob"`, `reason=…`. **Status**: green.

`propose_revoke` scans every record for grants matching the principal and emits a `revoke` op per affected record. Here `p.bob` is granted on `rec.api.deploy` (users field), so one `revoke` op was emitted with `remove: {users: [p.bob]}`. The structure mirrors `propose_rotation`: same receipt envelope (`sha256` + `timestamp` + `inputs`), same `mock_provider_only` / `applied: false` invariants. **Crucially**, `propose_revoke` does **not** disable the principal — it only removes their grants. That distinction is what separates it from `propose_offboard` (next tool).
