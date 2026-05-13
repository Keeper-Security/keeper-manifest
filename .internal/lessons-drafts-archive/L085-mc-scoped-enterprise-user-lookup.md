# L085 — MC-Scoped Enterprise User Lookup Requires SwitchToMcCommand Context

**Status**: draft  
**Author**: Sibling-T  
**Date**: 2026-05-14  
**Related**: L073 (onion-layer halts), L074 (read-cross-scope-vs-write-owning-scope), evidence-520

---

## Observation

When deleting orphan invited-admin users from Keeper MSP managed companies,
the teardown script issued `enterprise_user_delete` in the MSP-parent enterprise context
but could not resolve the `enterprise_user_id` because the users weren't visible there.

The script's `discover_enterprise_user_id` function:
1. Captured output of `EnterpriseInfoCommand` via `contextlib.redirect_stdout` — empty string
2. Queried `params.enterprise['users']` — returned only 1 user (the MSP admin itself)

Both approaches returned "not found", causing the script to log "already absent or never existed"
and report success — a **false positive clean**.

---

## Root cause

Invited-admin users (status=`invited`) are stored in the **MC sub-enterprise** for the managed
company they were invited into (e.g., acme-corp mc_id=329108), **not** in the MSP-parent enterprise.

`params.enterprise` in an MSP admin session is the MSP's own enterprise data.
It contains only the MSP admin(s).

`contextlib.redirect_stdout` does not capture Commander's output because Commander writes
to the OS-level file descriptor (`sys.__stdout__`), not the Python `sys.stdout` variable.

---

## Pattern that works

```python
from keepercommander.commands.msp import SwitchToMcCommand, SwitchToMspCommand, mc_params_dict
from keepercommander import api

SwitchToMcCommand().execute(params, mc=str(mc_id))
mc_p = mc_params_dict[mc_id]
api.query_enterprise(mc_p)

users = mc_p.enterprise.get('users', [])
found = [u for u in users if u.get('username','').lower() == email.lower()]
enterprise_user_id = found[0]['enterprise_user_id'] if found else None

# Issue RPC in MC context
api.communicate(mc_p, {'command': 'enterprise_user_delete', 'enterprise_user_id': enterprise_user_id})

SwitchToMspCommand().execute(params)  # restore MSP context
```

---

## Rule

**For any operation on MC sub-enterprise users (read or write):**

1. Switch to the MC context with `SwitchToMcCommand().execute(params, mc=str(mc_id))`
2. Retrieve `mc_p = mc_params_dict[mc_id]`
3. Call `api.query_enterprise(mc_p)` to warm the MC enterprise cache
4. Issue all queries and RPCs against `mc_p`, not `params`
5. Restore MSP context with `SwitchToMspCommand().execute(params)`

This is `mc_p.enterprise` (MC sub-enterprise), not `params.enterprise` (MSP parent enterprise).

---

## Corollary

`EnterpriseUserCommand.execute(params, ...)` always operates in the current enterprise context.
In an MSP session, that context is the MSP parent.
To delete a user from an MC, either:
- Use `SwitchToMcCommand` → `enterprise_user_delete` RPC via `mc_p`, or
- Issue the RPC directly via `api.communicate(mc_p, rq)` after the switch.

---

## Evidence

- Teardown attempt 1 (16:53 UTC+1): all 5 targets reported "absent" (false positive — MC-scope blind)
- View-B MC query (16:56 UTC+1): all 5 confirmed present with `status=invited` and resolved IDs
- Teardown attempt 2 (16:58 UTC+1): 5/5 OK with MC-scoped delete
- Verification pass (17:08 UTC+1): all 5 confirmed `[GONE]`

Full run log: `.internal/evidence/msp-lab/500-519/520-T-teardown-rpc-bypass-mc-scoped-2026-05-14.md`
