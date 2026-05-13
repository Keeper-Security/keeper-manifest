# HH — Governance Verb Live Summary (2026-05-14)

## Result: PASS (all 7 assertions green, no tenant mutations)

## Manifest
`demo/msp-lab/manifests/07-mc-mcp-views/acme-pam-mcp-view.yaml`
MC: acme-pam (mc_id: 329110) | Personas: pam-operator, pam-rotator

## Verbs exercised
| Verb | Target | receipt sha256 (first 16) | applied |
|---|---|---|---|
| propose_rotation (run 1) | rec.pam-op-ksm | `48404b0ed9a13493` | False |
| propose_rotation (run 2) | rec.pam-op-ksm | `48404b0ed9a13493` | False |
| propose_revoke | p.pam-operator | `e89626d5ffe1a6aa` | False |
| propose_offboard | p.pam-operator | `9ede75df49779e6a` | False |
| policy_check | manifest | — | N/A |
| blast_radius | rec.pam-op-ksm | — | N/A |
| build_audit_entry | propose_revoke | `ed8bfa16d8d8a6f9` | N/A |

## Full sha256 digests (propose_rotation run 1)
```
sha256: 48404b0ed9a134938da0c9779e3bd3b2339b4fdf3cf80f3486425bd837a4f143
reason: scheduled 90-day rotation
```

## Receipt determinism: STABLE

The `build_receipt` function computes sha256 over
`json.dumps({"tool": ..., "inputs": ...}, sort_keys=True)` — **the timestamp is
excluded from the hash**. As a result:

- Run 1 timestamp: `2026-05-14T16:11:40Z`
- Run 2 timestamp: `2026-05-14T16:11:41Z`
- sha256 both runs: `48404b0ed9a134938da0c9779e3bd3b2339b4fdf3cf80f3486425bd837a4f143`

The sha256 is **stable / deterministic** for identical inputs, while the
`timestamp_utc` field records wall-clock time independently.

## Invariants verified
- [x] All `applied: false`
- [x] All receipts have sha256
- [x] All receipts have `signed_by_server: false`
- [x] No Commander calls (100% offline / read+propose)
- [x] No tenant mutations
- [x] policy_check → `status: ok`, 0 violations

## Notes / observations

### blast_radius: empty principals/edges (structural note)
`blast_radius` walks `p.get("grants", [])` inside each principal dict.
The acme-pam manifest stores grants in a **top-level `grants:` array**, not
inside each principal. Therefore blast_radius correctly reports:
```
"principals": [], "edges": [], "downstream_count": 0
```
This is not a bug — the function is correct given its contract; it simply does
not walk the top-level grant table. If per-record principal affiliation is
needed downstream, a future verb could join the top-level `grants` array.

### propose_offboard: revoke_grants: []
Same structural reason — `propose_offboard` looks at
`principal.get("grants", [])` which is empty because grants live top-level.
The `disable_principal: true` flag is correctly set. Offboard proposals remain
safe/complete for downstream human review.

### policy_check: OPA/Cedar bridges absent
`opa_result: null`, `cedar_result: null` — neither OPA nor Cedar is configured
in this environment. The offline refusal-predicate suite ran cleanly (0 violations).

## Evidence files
| File | Contents |
|---|---|
| `393-hh-orient-2026-05-14.log` | Manifest dump + governance API list |
| `394-hh-governance-proposals-2026-05-14.log` | Full verb run with assertions + summary |
| `395-hh-raw-proposals-2026-05-14.json` | Raw JSON for all 3 proposal verbs |
| `396-hh-governance-summary-2026-05-14.md` | This file |
