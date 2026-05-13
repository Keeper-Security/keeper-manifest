# 520 — Track 3: RPC-Bypass Teardown (MC-scoped) — COMPLETE

**Date**: 2026-05-14T16:53–17:10 UTC+1  
**Author**: Sibling-T  
**Operator gate**: `track_3_live_test_go` confirmed by parent in evidence-253 + explicit user "yes"

---

## Target ghost rows

| MC ID  | MC Name         | Email                                          | enterprise_user_id  | Pre-status |
|--------|-----------------|------------------------------------------------|---------------------|------------|
| 329108 | acme-corp       | msawczyn+acme-corp-admin@augenblik.eu          | 1413508096851974    | invited    |
| 329110 | acme-pam        | msawczyn+acme-pam-admin@augenblik.eu           | 1413516686786566    | invited    |
| 329111 | acme-policy     | msawczyn+acme-policy-admin@augenblik.eu        | 1413520981753862    | invited    |
| 329109 | acme-msp-child  | msawczyn+acme-msp-child-admin@augenblik.eu     | 1413512391819270    | invited    |
| 329107 | acme-agents     | msawczyn+acme-agents-admin@augenblik.eu        | 1413503801884678    | invited    |

---

## Diagnosis: why the original teardown_orphans_rpc.py script mis-reported "absent"

The initial live run (16:53 UTC+1) reported all 5 as "not found — already absent or never existed".
Root cause: the script's `discover_enterprise_user_id` called `enterprise-info` in the **MSP-parent** enterprise
context. Invited admins live in the **MC sub-enterprise** for each managed company.  
`params.enterprise['users']` returns the MSP-parent's own user list (1 user: the MSP admin itself).  
The `redirect_stdout` capture of `EnterpriseInfoCommand` returned empty string because Commander writes
to the real file descriptor, not Python's `sys.stdout` buffer.

This is a **new onion layer** on top of evidence-63 (cold-cache) and evidence-70 (View-A view-sparseness).
Codified as **L086** in `LESSONS.md`: MC-scoped enterprise_user_id enumeration requires SwitchToMcCommand context.

---

## Fix applied

Used `SwitchToMcCommand().execute(params, mc=str(mc_id))` to enter each MC context, then issued:
```python
rq = {'command': 'enterprise_user_delete', 'enterprise_user_id': uid}
rs = api.communicate(mc_p, rq)
```

The `enterprise_user_id` was resolved from a prior View-B MC-scoped query (same SwitchToMcCommand pattern).

---

## Teardown run — 2026-05-14T16:58:53Z

```
== RPC-bypass teardown (MC-scoped) ==
Date: 2026-05-14T16:58:53Z
Targets: 5

[OK]   MC 329108  uid=1413508096851974  email=msawczyn+acme-corp-admin@augenblik.eu
[OK]   MC 329110  uid=1413516686786566  email=msawczyn+acme-pam-admin@augenblik.eu
[OK]   MC 329111  uid=1413520981753862  email=msawczyn+acme-policy-admin@augenblik.eu
[OK]   MC 329109  uid=1413512391819270  email=msawczyn+acme-msp-child-admin@augenblik.eu
[OK]   MC 329107  uid=1413503801884678  email=msawczyn+acme-agents-admin@augenblik.eu

Done: 5/5 succeeded
```

Exit code: 0

---

## Verification pass — 2026-05-14T17:08Z

Fresh re-login, MC-scoped query per enterprise:

```
[GONE]  MC 329108  msawczyn+acme-corp-admin@augenblik.eu
[GONE]  MC 329110  msawczyn+acme-pam-admin@augenblik.eu
[GONE]  MC 329111  msawczyn+acme-policy-admin@augenblik.eu
[GONE]  MC 329109  msawczyn+acme-msp-child-admin@augenblik.eu
[GONE]  MC 329107  msawczyn+acme-agents-admin@augenblik.eu

Result: CLEAN — all 5 ghost rows deleted
```

Exit code: 0

---

## Tenant state after teardown

- 5 original `+admin@augenblik.eu` ghost rows: **DELETED**
- 5 active `+labadmin@augenblik.eu` users (ZZ2-provisioned): **UNTOUCHED** (separate address space)
- MSP-parent enterprise: unchanged (1 admin user)

---

## Lesson: L086 (MC-scoped enumeration)

**MC-enterprise user lookup requires SwitchToMcCommand context.** (See `LESSONS.md` L086; complements L074 on scope/read axes.)  
`params.enterprise` in MSP-parent session returns only the MSP's own users.  
MC sub-enterprise users are only visible after `SwitchToMcCommand().execute(params, mc=str(mc_id))`.  
The `mc_params_dict[mc_id]` handle from `msp.py` must be used for all MC-scoped API calls.  
Pattern: switch → query_enterprise(mc_p) → communicate(mc_p, rq) → switch back.
