# II — Stub-to-Live Upgrade Summary (2026-05-14)

## keeper-ksm.v1 governance wrapper
- Before: `NotImplementedError("pending Sibling-D Y1")` on all three methods
- After: live — thin delegation to `keeper_manifest.governance.proposals.*`
- `target_mc` surfaced in rotation proposal metadata when manifest record carries it (Sibling-D Y1)
- `manifest_data` is optional (falls back to `self._manifest_data`, then `{}`) so callers and tests can omit it
- Sibling-D Y1 substrate: `target_mc: str | int | None = None` field in `KsmManifestV1` (models_ksm.py:127)
- Added missing `propose_revoke` (stub only had rotation + offboard noted; revoke was there but broken)

## msp-target-admin-bootstrap.v1 governance wrapper
- Before: `NotImplementedError("pending Sibling-D Y2")` on propose_rotation + propose_offboard; `propose_revoke` was entirely absent
- After: live — thin delegation to `keeper_manifest.governance.proposals.*`
- `is_admin_record` surfaced in rotation proposals when `admin` flag present on record (Sibling-D Y2)
- Added missing `propose_revoke` method (was not in the stub at all)
- Sibling-D Y2 substrate: `admin: bool` recognized in `msp_target_admin_bootstrap.py` apply wire (Y₂ gap-C comment line 312)

## blast_radius / propose_offboard grants fix
- Root cause: both functions looked for grants inside each principal dict
  (`principal.get("grants", [])`) — this key is never populated; the manifest
  stores grants in a top-level `grants:` array
- `blast_radius`: replaced per-principal loop with top-level `manifest_data.get("grants", [])`
  filter; matches by `record_uid_ref`; builds `affected_principals` (uid_ref strings)
  and `principals` (full principal dicts) from the top-level grants
- Added `affected_principals` key (list of uid_ref strings) to `blast_radius` return dict
- `propose_offboard`: reads top-level grants filtered by `principal_uid_ref`; builds
  `affected_records` (list of record_uid_refs); adds `affected_records` to both the
  `plan` sub-dict and the top-level proposal dict

## Smoke results (acme-pam-mcp-view.yaml — 3 grants, 2 principals, 3 records)
- `blast_radius("rec.pam-op-ksm")`:
  - Before: `affected_principals: []`
  - After:  `affected_principals: ['p.pam-operator']` ✓
- `propose_offboard("p.pam-operator")`:
  - Before: `affected_records: []`, `revoke_grants count: 0`
  - After:  `affected_records: ['rec.pam-op-ksm', 'rec.pam-connection']`, `revoke_grants count: 2` ✓
- `blast_radius("rec.pam-rot-ksm").affected_principals: ['p.pam-rotator']` ✓

## Test results
- RED baseline: 7 tests failing (3 keeper-ksm + 1 bootstrap-has-propose-methods + 3 bootstrap actual calls)
- GREEN after: 27/27 per-family tests passing; 35/35 full governance suite passing

## Evidence files
- 364: orientation read log
- 365: RED test baseline output
- 366: GREEN per-family test output (27 passed)
- 367: full governance suite output (35 passed)
- 368: grants-fix smoke run

## Caveats
- Bootstrap `propose_revoke` was not in the stub at all (stub had only rotation + offboard);
  test `test_bootstrap_governance_has_propose_methods` caught this and went RED correctly
- The `target_mc` for KSM is on the manifest record dict (from a "records:" view manifest),
  not on the raw `KsmManifestV1` model which uses a different schema shape. Governance
  wrappers work with plain manifest dicts (the MCP view / flat dict representation),
  not the typed pydantic model, so this is correct behaviour
- `_summarise_blast_radius` inside `proposals.py` calls `blast_radius` internally;
  after the fix, rotation proposals will now have non-zero `principal_count` in
  `blast_radius_summary` when grants are present — this is the correct behaviour
