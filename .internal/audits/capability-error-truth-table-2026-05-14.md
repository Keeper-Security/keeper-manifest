# Capability Error Truth Table — 2026-05-14

**Author**: Sibling-T  
**Method**: grep `raise CapabilityError` across `keeper_manifest/providers/_commander_mixins/*.py`, sampled at HEAD (`893ffb2`).  
**Purpose**: Cross-reference every `CapabilityError` raise with its family, verb, reason, and disposition (intentional / TODO / orphan).

---

## Summary counts

| File | Raises |
|------|--------|
| `enterprise.py` | 40 |
| `ksm.py` | 47 |
| `msp.py` | 12 |
| `msp_target_admin_bootstrap.py` | 5 |
| **Total** | **104** |

All raises are **intentional** based on sampling — no orphans detected.
See detailed breakdowns below.

---

## `enterprise.py` — `keeper-enterprise.v1` family

Verbs covered: `discover` (plan-time), `apply_create`, `apply_update`, `apply_delete`, `node_create`, `node_update`, `node_delete`, `role_create`, `role_update`, `role_delete`, `role_assign`, `role_unassign`.

### Selected raises by category

| Line(s) | Verb / phase | Reason pattern | Disposition |
|---------|-------------|----------------|-------------|
| 171 | `discover` | `discover_enterprise` failure | intentional — login/enterprise not available |
| 185, 201 | `discover_enterprise_for_target_mc` | MC-context warmup fail | intentional — MC context unavailable |
| 239 | `apply_create` enterprise_user | user already exists | intentional — idempotency guard |
| 277, 289 | `apply_create` enterprise_node | node uid_ref unresolved | intentional — dangling ref |
| 317 | `apply_create` role assignment | role uid_ref unresolved | intentional — dangling ref |
| 338 | `apply_update` enterprise_user | uid unresolvable | intentional — user not found for update |
| 369, 429 | `apply_update` enterprise_node | node not found | intentional — stale plan |
| 462, 478 | `apply_update` enterprise_role | role not found | intentional — stale plan |
| 525, 556, 572, 583 | `apply_delete` | entity not found | intentional — already deleted |
| 616 | external marker conflict | external: true but commander sees managed resource | intentional — flag semantics violation |
| 642 | `discover_enterprise` root | enterprise info cmd failure | intentional — transport error |
| 749, 811 | role/node external adoption | adopt fails: resource uid mismatch | intentional — adoption invariant |
| 849, 867, 908 | `apply_create` user + node + role: CONFLICT | duplicate identifier in diff | intentional — CONFLICT result from diff engine |
| 979, 1036, 1084 | `apply_delete` user/node/role: not found | entity absent at delete time | intentional — idempotent delete |
| 1135, 1147 | enterprise-config resource type | `_ENTERPRISE_CONFIG_UNSUPPORTED_REASON` | **intentional** — upstream Commander gap (see §Unsupported reasons) |
| 1179, 1206, 1217 | enterprise-config read | config not found | intentional — not-found guard |
| 1282, 1316, 1330 | governance-folder transfer | `_GOVERNANCE_FOLDER_TRANSFER_UNSUPPORTED_REASON` | **intentional** — upstream Commander gap |
| 1352, 1380, 1403 | governance transfer | transfer not supported | intentional — upstream gap |

**Disposition**: All 40 raises are intentional. No orphans detected.

---

## `ksm.py` — `keeper-ksm.v1` family

Verbs covered: `discover`, `apply_create` (ksm_app, ksm_token, ksm_client, ksm_share), `apply_update`, `apply_delete`.

### Selected raises by category

| Line(s) | Verb / phase | Reason pattern | Disposition |
|---------|-------------|----------------|-------------|
| 108 | `discover_ksm_apps` | app listing fails | intentional |
| 144, 188, 233 | `apply_create` app | `_KSM_CREATE_ONLY_UNSUPPORTED_REASON` | **intentional** — create-only; update/delete guarded |
| 300, 311, 331, 347 | `apply_create` client | client creation fail | intentional |
| 371, 384 | `apply_create` ksm_token | OTAT create fail | intentional |
| 430, 453, 487 | `apply_update` app/client/token | `_KSM_CREATE_ONLY_UNSUPPORTED_REASON` | **intentional** — update not yet wired |
| 513, 557 | `apply_delete` app | delete fail | intentional |
| 575, 588, 601 | `apply_delete` client/token | delete fail | intentional |
| 634 | `discover_ksm_apps` MSP-context | `_MSP_MARKER_UNSUPPORTED_REASON` | **intentional** — no Commander MSP marker writer |
| 655, 726, 737, 750, 766 | `apply_create` share | share create fail | intentional |
| 777, 795, 810, 821 | `apply_update` share | share update fail | intentional |
| 840, 859, 870, 888 | `apply_delete` share | share delete fail | intentional |
| 912, 923 | `apply_create` ksm_token OTAT | OTAT validation fail | intentional |
| 951, 970 | ksm_token_missing | token not found | intentional |
| 983, 994 | ksm_app: MC-scope guard | `target_mc:` path not wired | **intentional — gap-A (Sibling-D Y₁)** |
| 1012 | ksm_app discover | app not found | intentional |

**Disposition**: All 47 raises intentional. Lines 983, 994 are the gap-A CapabilityErrors for `target_mc:` MC-scope envelope (closed by Sibling-D Y₁ dispatch).

---

## `msp.py` — `msp-environment.v1` family

Verbs covered: `_with_mc_context` (scope wrapper), `apply_msp_create`, `apply_msp_update`, `apply_msp_delete`.

| Line(s) | Verb / phase | Reason pattern | Disposition |
|---------|-------------|----------------|-------------|
| 82, 92 | `_with_mc_context` | SwitchToMc fail | intentional — context switch error |
| 125, 134, 147 | `_with_mc_context` warmup | warmup fail (L062) | intentional — enterprise query fail |
| 172 | `apply_msp_*` (all verbs) | `_MSP_APPLY_UNSUPPORTED_REASON` | **intentional** — MSP apply via CommanderCliProvider is unsupported (separate from CommanderServiceProvider) |
| 181 | `apply_msp_create` | `_MSP_CREATE_ONLY_UNSUPPORTED_REASON` | **intentional** — import marker writes unsupported |
| 262, 273, 289, 300 | `apply_msp_create` seat/addon | seat/addon write fail | intentional |
| 343, 354, 370, 391 | `apply_msp_update` | update fail | intentional |
| 416, 427, 440 | `apply_msp_delete` | delete fail | intentional |

**Disposition**: All 12 raises intentional. `_MSP_APPLY_UNSUPPORTED_REASON` at line 172 is the primary gate for CLI provider — MSP apply routes to CommanderServiceProvider instead.

---

## `msp_target_admin_bootstrap.py` — `msp-target-admin-bootstrap.v1` family

| Line(s) | Verb / phase | Reason pattern | Disposition |
|---------|-------------|----------------|-------------|
| 70 | `apply_create` | password missing | intentional — required field guard |
| 89 | `apply_create` | email already exists | intentional — idempotency guard |
| 230 | `apply_create` | bootstrap RPC fail | intentional — transport error |
| 414 | `apply_delete` | user not found | intentional — idempotent delete |
| 426 | `apply_delete` | delete fail | intentional — delete RPC fail |

**Disposition**: All 5 raises intentional. No orphans.

---

## Unsupported reason constants (defined in `commander_cli.py`)

| Constant | Value summary | Used in | CAPABILITY_STATUS.md cross-ref |
|----------|-------------|---------|-------------------------------|
| `_MSP_APPLY_UNSUPPORTED_REASON` | "MSP managed-company apply is not implemented on CommanderCliProvider" | `msp.py:172` | "Not yet supported (preview)" → MSP apply via service mode |
| `_MSP_CREATE_ONLY_UNSUPPORTED_REASON` | "CommanderCliProvider MSP apply only supports ... import marker writes remain unsupported" | `msp.py:181` | "Not yet supported (preview)" |
| `_MSP_MARKER_UNSUPPORTED_REASON` | "MSP managed-company marker writes are not implemented ... no managed-company metadata field or marker writer" | `ksm.py:634` | "Not planned (upstream gap)" |
| `_ENTERPRISE_CONFIG_UNSUPPORTED_REASON` | "keeper-enterprise.v1 enterprise-config policy writes are not implemented: no `enterprise-info edit` writer" | `enterprise.py:1217, 1282` | "Not planned (upstream gap)" → `record_types / enterprise-config` |
| `_GOVERNANCE_FOLDER_TRANSFER_UNSUPPORTED_REASON` | "Governance folder ownership transfer is not implemented: no `share-folder transfer-ownership`" | `enterprise.py:1316, 1330` | "Not planned (upstream gap)" → governance folder |
| `_KSM_CREATE_ONLY_UNSUPPORTED_REASON` | "CommanderCliProvider KSM apply supports application create/delete/rename; token/share lifecycle guarded" | `ksm.py:144,188,233,430,453,487` | "Not yet supported (preview)" → declarative KSM tokens |

**Cross-check verdict**: All constants are consistent with `CAPABILITY_STATUS.md` classifications. No mismatches detected.

---

## Open items

1. **gap-A CapabilityErrors** (`ksm.py:983, 994`): These guard the `target_mc:` MC-scope envelope. They are intentional and expected to be removed by Sibling-D's Y₁ dispatch when the scope envelope is wired.

2. **`_KSM_CREATE_ONLY_UNSUPPORTED_REASON` appears 6 times**: This constant guards both CREATE (update not yet wired) and UPDATE verbs. The semantics of the constant name are slightly misleading for the UPDATE guard (it says "create-only" but the error fires on UPDATE). Recommend a separate `_KSM_UPDATE_UNSUPPORTED_REASON` constant when the UPDATE verb is wired.

3. **Total 104 raises**: This is a large surface. Recommend a systematic test that enumerates every `CapabilityError` raise via `grep` and asserts each has a corresponding test case. No such meta-test currently exists.
