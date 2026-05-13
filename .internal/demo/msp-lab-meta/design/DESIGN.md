# keeper-manifest MSP-lab extension — design doc

**Status:** Phase A recon complete; Phase B+C in progress.
**Authored:** 2026-05-14 by autonomous run; review before Friday demo.
**Operator directive:** "create users with keeper admin rights to manage the MCs individually and properly... play with it all autonomously and extend the usefulness of keeper manifest and all capabilities and ensure all gaps of what is possible are closed"

---

## 1. Current capability map (verified in code)

### MSP family (`apply_msp_plan`)

| Verb | Status | Source |
|---|---|---|
| `MSPAddCommand` (mc-create) | WIRED, live-verified (5 MCs created 2026-05-14 10:13Z) | `_commander_mixins/msp.py:160` |
| `MSPUpdateCommand` (mc-update) | WIRED | `_commander_mixins/msp.py:220` |
| `MSPRemoveCommand` (mc-delete) | WIRED, gated on `allow_delete=True` | `_commander_mixins/msp.py:292` |
| Idempotency normalization | **BROKEN** — see §3 | `_commander/msp.py:230` |

### Enterprise family (`apply_enterprise_plan`)

| Resource type | Apply | Notes |
|---|---|---|
| `enterprise_team` CREATE | WIRED via `EnterpriseTeamCommand(add=True, ...)` | `enterprise.py:611` |
| `enterprise_team` UPDATE | WIRED via `EnterpriseTeamCommand(team=[id], force=True, ...)` | `enterprise.py:662` |
| `enterprise_role` CREATE | WIRED via `EnterpriseRoleCommand(add=True, role=[name], node=ref)` | `enterprise.py:759` |
| `enterprise_role` UPDATE | WIRED with rename | `enterprise.py:770` |
| `enterprise_user` CREATE | **NOT WIRED** — raises `CapabilityError` | `enterprise.py:717` |
| `enterprise_user` UPDATE | NOT WIRED | `enterprise.py:717` |
| `enterprise_node` | NOT FOUND in apply_enterprise_plan (only in SCIM path) | gap |
| `enforcement` | NOT WIRED | gap |
| `alias` | NOT WIRED | gap |
| `role_assignment` | NOT WIRED | gap |

### SCIM family (`apply_scim_plan`)

| Resource type | Status |
|---|---|
| `scim_push` | WIRED via `ScimPushCommand` |
| `scim_user` (invite via `EnterpriseUserCommand(add=True, invite=True, ...)`) | **WIRED** at `enterprise.py:499-548` — this is the pattern to mirror for `keeper-enterprise.v1` user CREATE |
| `scim_role` / `scim_team` / `scim_node` | WIRED |
| role/team membership at invite-time | NOT WIRED (Commander limitation) — line 473-486 |

### MC context switching

| Verb | Source | Used in keeper-manifest? |
|---|---|---|
| `SwitchToMcCommand` (`switch-to-mc <id_or_name>`) | `Commander/commands/msp.py:285` | **NO** |
| `SwitchToMspCommand` (`switch-to-msp`) | `Commander/commands/msp.py:270` | NO |
| State globals (`current_mc_id`, `mc_params_dict`, `msp_params`) | `commands/msp.py:162-163` | NO |
| CLI dispatcher params-swap (uses `mc_params_dict[current_mc_id]` post-switch) | `Commander/cli.py:213-217` | NOT mirrored |

**No code path in keeper-manifest currently switches into MC context.** All applies hit MSP-level enterprise. For per-MC user creation, we need a switching helper.

---

## 2. Design — extensions added by this work

### 2.1 `_with_mc_context` helper (NEW — `_commander_mixins/msp.py`)

```python
def _with_mc_context(self, mc: str | int, fn: Callable[[Any], Any]) -> Any:
    """Switch session to MC context, run fn(mc_params), switch back.

    - mc: MC name or enterprise_id (int or numeric string)
    - fn: callable(mc_params) -> any. Receives MC-scoped KeeperParams.

    Wraps Commander's SwitchToMcCommand/SwitchToMspCommand globals safely.
    NOT thread-safe (Commander's switch state is module-global). For
    keeper-manifest's serial apply this is fine.
    """
```

Lifecycle:
1. Save current MSP params via `self._get_keeper_params()`
2. `SwitchToMcCommand().execute(msp_params, mc=str(mc))` → populates `msp.current_mc_id` + `msp.mc_params_dict[mc_id]`
3. Look up `mc_params = msp.mc_params_dict[msp.current_mc_id]`
4. Call `fn(mc_params)` — fn uses these MC-scoped params for Commander commands
5. Finally clause: `SwitchToMspCommand().execute(msp_params)` to restore — even on exception

### 2.2 `target_mc` manifest field (NEW — `keeper-enterprise.v1` schema)

```yaml
schema: keeper-enterprise.v1
target_mc: "acme-corp"    # OR: target_mc: 329108
nodes: [...]
users: [...]
roles: [...]
```

Optional, top-level. When present, provider wraps the entire `apply_enterprise_plan` in `_with_mc_context`. When absent, apply runs at the current session's enterprise level (MSP-direct or single-tenant).

Provider integration:
```python
def apply_enterprise_plan(self, plan, manifest, *, dry_run=False):
    target_mc = getattr(manifest, 'target_mc', None)
    if target_mc and not dry_run:
        return self._with_mc_context(
            target_mc,
            lambda mc_params: self._apply_enterprise_plan_inner(plan, manifest, mc_params, dry_run=False),
        )
    return self._apply_enterprise_plan_inner(plan, manifest, None, dry_run=dry_run)
```

The inner method threads `mc_params` (or None for MSP-direct) through to each Commander command invocation. When `mc_params` is None, `self._get_keeper_params()` is used (current behaviour).

### 2.3 `enterprise_user` CREATE wire (NEW — `apply_enterprise_plan`)

Mirrors the SCIM invite pattern (`enterprise.py:499-548`):

```python
if rt == "enterprise_user" and change.kind is ChangeKind.CREATE:
    email = str(payload_after.get("email") or change.uid_ref or "")
    display_name = payload_after.get("name")
    job_title = payload_after.get("job_title")
    node_hint = payload_after.get("node_uid_ref")

    # Reject invite-time role/team attach (Commander limit, see SCIM rationale)
    role_refs = payload_after.get("role_uid_refs") or []
    team_refs = payload_after.get("team_uid_refs") or []
    if role_refs or team_refs:
        raise CapabilityError(
            reason="enterprise-user invite cannot atomically attach roles/teams; "
                   "use a separate update row after invite acceptance",
            ...
        )

    _kwargs = {"add": True, "invite": True, "email": [email], "force": True}
    if display_name: _kwargs["displayname"] = str(display_name)
    if node_hint:   _kwargs["node"] = str(node_hint)
    if job_title:   _kwargs["jobtitle"] = str(job_title)

    EnterpriseUserCommand().execute(active_params, **_kwargs)
```

Where `active_params` = `mc_params` if in MC context, else `self._get_keeper_params()`.

### 2.4 `enterprise_user` UPDATE wire (NEW — for post-invite role assignment)

```python
if rt == "enterprise_user" and change.kind is ChangeKind.UPDATE:
    before = change.before or {}
    after = change.after or {}
    email = after.get("email") or before.get("email")

    # Compute diffs
    before_roles = set(before.get("role_uid_refs") or [])
    after_roles  = set(after.get("role_uid_refs") or [])
    add_roles    = sorted(after_roles - before_roles)
    remove_roles = sorted(before_roles - after_roles)

    before_teams = set(before.get("team_uid_refs") or [])
    after_teams  = set(after.get("team_uid_refs") or [])
    add_teams    = sorted(after_teams - before_teams)
    remove_teams = sorted(before_teams - after_teams)

    _kwargs = {"email": [email], "force": True}
    if add_roles:    _kwargs["add_role"]    = [_strip_role_ref(r) for r in add_roles]
    if remove_roles: _kwargs["remove_role"] = [_strip_role_ref(r) for r in remove_roles]
    if add_teams:    _kwargs["add_team"]    = [_strip_team_ref(t) for t in add_teams]
    if remove_teams: _kwargs["remove_team"] = [_strip_team_ref(t) for t in remove_teams]

    # status transitions
    if after.get("lock_status") == "locked" and before.get("lock_status") != "locked":
        _kwargs["lock"] = True
    elif after.get("lock_status") == "unlocked" and before.get("lock_status") == "locked":
        _kwargs["unlock"] = True
    if after.get("expire_master_password") and not before.get("expire_master_password"):
        _kwargs["expire"] = True
    if after.get("disable_2fa") and not before.get("disable_2fa"):
        _kwargs["disable_2fa"] = True

    EnterpriseUserCommand().execute(active_params, **_kwargs)
```

This covers the post-invite role/team assignment that is the actual "give them admin rights" step.

### 2.5 MSP idempotency drift fix (R2 patch — `_commander/msp.py`)

Three normalizations needed in `_msp_update_command_kwargs` and/or the read-back path:

1. **file_plan slug normalization** — when reading back tenant state, map display name `"1TB"` → slug `"STORAGE_1TB"` via `MSP_FILE_PLANS` constant. Diff then compares slug-vs-slug.
2. **Plan-tier auto-bundled addons as read-only** — query Commander's plan-permits (`msp-info --restriction` data structure) to know which addons are auto-bundled per plan tier, and exclude them from `remove_addon`. Or simpler: **treat addons as ADD-ONLY by default** (require explicit `allow_addon_removal: true` flag to issue `remove_addon`).
3. **`mc_enterprise_id` excluded from diff** — already a read-only attribute by intent; the diff engine should drop it before comparing. Filter in the MSP comparator.

R2 cheapest single-PR landing: fix file_plan + treat auto-bundled as read-only + drop mc_enterprise_id. ~4-8h.

### 2.6 Other gaps surfaced (not closing in this run unless time permits)

- `enterprise_node` apply in `apply_enterprise_plan` — currently only in SCIM path. Easy port.
- `enforcement` apply — `EnterpriseRoleCommand` accepts enforcements via `--enforcements`. Wire it.
- `alias` apply — `EnterpriseUserCommand --add-alias`. Wire it.
- `role_assignment` separate from user — currently we expect role assignment via user's `role_uid_refs`. Could also wire `enterprise-role --add-user`.
- `keeper-enterprise.v1` `target_mc` schema field needs typed loader update (`models_enterprise.py`).

---

## 3. Live findings (informing R2 design)

### MSP idempotency drift (from 2026-05-14 10:14Z re-plan)

| Drift source | Manifest declares | Tenant returns | Diff verdict |
|---|---|---|---|
| `file_plan` slug-vs-display | `STORAGE_100GB` | `1TB` | `!= update` (should noop) |
| Plan-tier auto-bundled addons | (not declared) | `enterprise_audit_and_reporting`, `enterprise_breach_watch`, `keeper_endpoint_privilege_manager(20)` (varies by plan) | `!= remove_addon` (DESTRUCTIVE — would strip plan-tier bundles) |
| `mc_enterprise_id` | (not declared) | `329108` etc. | `!= update` (should be read-only) |

Confirmed in `.internal/evidence/msp-lab/05-commander-replan-2026-05-14.json`.

### enterprise_user invite — Commander's email behaviour

When `EnterpriseUserCommand(add=True, invite=True, email=["..."])` runs:
- Commander sends invitation email to that address via tenant's email template (configurable via `enterprise-node --invite-email`).
- New user has status `invited` until acceptance.
- Acceptance flow: click link → set master password → optionally complete 2FA → status becomes `active`.
- Until accepted, role/team assignment via `--add-role`/`--add-team` **silently no-ops** (Commander matches users by email but won't bind roles to pending invites).

**Operator-side implication:** `augenblik.eu` is registered to operator, so invites delivered there are receivable. 5 invite acceptances are 5 manual link-clicks (one inbox).

---

## 4. Execution plan

| Phase | Work | Output | Gate |
|---|---|---|---|
| A | Recon + this design doc | `demo/msp-lab/design/DESIGN.md` (this file) | done |
| B | Failing tests (TDD RED): `tests/test_msp_idempotency_normalization.py`, `tests/test_enterprise_user_apply.py`, `tests/test_target_mc_framing.py` | New test files | tests fail predictably |
| C | Source patches (TDD GREEN): C1 MSP drift, C2 target_mc + `_with_mc_context`, C3 enterprise_user CREATE+UPDATE, C4 ruff + pytest pass | Patched provider files + green tests | all tests pass |
| D | Live MSP wiring: D1 author `01-mc-admin-users.yaml` (5 admins @augenblik.eu, one per MC), D2 plan, D3 apply (sends 5 invites), D4 operator accepts, D5 author `02-mc-admin-roles.yaml` (role attach post-acceptance), D6 plan + apply | Two manifests + evidence | operator-gated at D3 + D5 |
| E | Wrap: SCAFFOLD updates, LAB.md MC admin entries, Stream 6 v1 draft, JOURNAL final consolidation, teardown manifest stub | Documentation deltas | done = Friday-demo-ready |

**Decisions taken autonomously (per operator's "play with it all autonomously" directive):**
- Email convention: `msawczyn+<mc-slug>-admin@augenblik.eu`
- One admin user per MC (5 total); standard test users deferred unless cross-user demo scenarios surface
- 2FA: NOT enforced from creation (keeps invite-acceptance fast); user can opt-in
- Drift handling: R3 immediate (don't re-apply MSP env during user work) + R2 folded into Phase C
- Push posture: local-only (operator confirmed)
- Code change scope: open-ended; touching `_commander_mixins/msp.py`, `_commander_mixins/enterprise.py`, `_commander/msp.py`, schema JSON, typed loader
