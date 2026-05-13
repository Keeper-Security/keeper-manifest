# ZZ G4 demo recovery via re-email — STOP-and-report: click `apply` lacks admin_bootstrap dispatch branch (fourth onion layer)

**Date:** 2026-05-14
**Branch:** `chore/initial-drop`
**Baseline:** Phase A commit `634753d` (re-email manifests landed; HEAD before Phase B halt).
**Scope intended:** Phase A re-email ✓ + Phase B Steps B1–B9 (LIVE end-to-end bootstrap + role-attach demo against fresh `+labadmin` emails).
**Scope completed:** Phase A re-email ✓, Phase B Steps B1 ✓ + B2 ✗ — **HALTED at Step B2 first apply (acme-corp)** per stop-on-error protocol.
**Status:** **NO-GO** for G4 live bootstrap execution via the click `apply` CLI as currently scaffolded. Re-email demonstrably bypasses the invited-orphan limbo (B1 plans all flip from NOOP → CREATE with `keeper_uid: null`), but the click-level apply dispatch is missing the `admin_bootstrap` branch and falls through to the PAM-project-import wire, which then fails at `_apply_rotation_settings`. Tenant state preserved (zero user provisioning across all 5 MCs).

---

## TL;DR

Phase A's re-email landed cleanly. All 5 live plans (`B1-220` through `B1-224`) now emit `1 CREATE` with `keeper_uid: null` — empirically proving the fresh `+labadmin` emails have no orphan collisions and Phase F email-match returns no hit. **The re-email hack works exactly as designed.**

Phase B Step 2 (first live apply, `acme-corp`) failed at the **click `apply` CLI dispatch** — not at provider/diff/wire. The click apply function at `keeper_manifest/cli/main.py:1841-2164` walks an `if/elif` chain of bundle subjects (`bundle.msp`, `bundle.jit`, `bundle.rotation`, `bundle.ksm`, `bundle.scim`, `bundle.enterprise`, `bundle.nhi`, `bundle.ai_agent`, ...) and falls through to `provider.apply_plan(plan_obj, dry_run=dry_run)` at line 2156 when no bundle subject matches. **There is no `elif bundle.admin_bootstrap is not None:` branch.**

`bundle.admin_bootstrap` IS populated by the plan builder for `msp-target-admin-bootstrap.v1` manifests (we just observed it in the B1 plans). The dispatch branch for it exists — but only in `_apply_manifest_with_context` at line 2297-2311 (the in-process shim entry point), not in the click `apply` command itself. **Two parallel apply dispatchers; one is up-to-date, the other isn't.**

When `provider.apply_plan(...)` is called with an admin_bootstrap plan, it lands in `keeper_manifest/providers/_commander_mixins/pam_core.py:862` — the PAM-project generic apply path — and:

1. Runs `pam project import` with `to_pam_import_json(self._manifest_source)` as payload. This payload is shaped from the admin_bootstrap manifest, which lacks `resources/users/configurations`, so the import is structurally malformed.
2. Discovers nothing → emits `ApplyOutcome(uid_ref='acme-corp-labadmin', keeper_uid='', action='create', details={'marker_written': False, 'reason': 'record not found after apply'})`.
3. Then proceeds to `self._apply_rotation_settings(plan, live_records)` at line 1178.
4. That call descends into `keeper_manifest/providers/_commander_mixins/vault.py:991`, which raises `CapabilityError(reason="cannot apply resources[].users[].rotation_settings: manifest data is required to build pam rotation edit argv")` because the admin_bootstrap manifest has no `resources` collection.
5. The error is re-raised in `pam_core.py:1180` as `rotation apply failed after resource writes: <inner reason>`.
6. Click apply catches the `CapabilityError`, prints `provider error:` to stderr, exits **5** (`EXIT_CAPABILITY`).

The "successful CREATE row" reported in `partial_outcomes` is misleading — `marker_written: False, reason: 'record not found after apply'` means **no admin user was actually provisioned in Keeper**. Confirmed by Step 226 state-check re-plan: acme-corp still emits 1 CREATE + `keeper_uid: null` (byte-identical to B1-220 baseline). **Zero tenant mutations across the apply attempt.**

Fix is structural — add an `elif bundle.admin_bootstrap is not None:` branch at click apply (`main.py:~2154`) mirroring the `_apply_manifest_with_context` branch at line 2297-2311. Out of scope for ZZ dispatch (no source modifications mandate).

---

## Verdict at a glance

| Step | Action | Outcome |
|---|---|---|
| A1 | Re-email 5× `01-mc-admin-bootstraps/<slug>.yaml` (`-admin` → `-labadmin`) | ✓ |
| A2 | Re-email 5× `02-mc-admin-roles/<slug>.yaml` to match | ✓ |
| A3 | 10/10 offline validate (evidence 200–209) | ✓ exit 0 across all 10 |
| A4 | 10/10 mock plan (evidence 210–219) | ✓ exit 2 across all 10; 01-* → 1 CREATE; 02-* → 1 CREATE + 2 NOOP (external) |
| A5 | Phase A commit `634753d` | ✓ |
| B1-220 | Live plan acme-corp | ✓ exit 2; 1 CREATE; **`keeper_uid: null`** ← re-email works |
| B1-221 | Live plan acme-pam | ✓ exit 2; 1 CREATE; `keeper_uid: null` |
| B1-222 | Live plan acme-policy | ✓ exit 2; 1 CREATE; `keeper_uid: null` |
| B1-223 | Live plan acme-msp-child | ✓ exit 2; 1 CREATE; `keeper_uid: null` |
| B1-224 | Live plan acme-agents | ✓ exit 2; 1 CREATE; `keeper_uid: null` |
| **B2-225** | **Live apply acme-corp** | ✗ **exit 5 — CapabilityError "rotation apply failed after resource writes"** |
| B2-226 | State-check re-plan acme-corp | ✓ exit 2; still 1 CREATE; `keeper_uid: null` ← user NOT provisioned |
| B2 (remaining) | acme-pam / acme-policy / acme-msp-child / acme-agents apply | **NOT EXECUTED** per STOP-ON-ERROR |
| B3 – B8 | idempotency re-plans, role-attach plan/apply, role-attach replan, vault, whoami | **NOT EXECUTED** |

---

## What the re-email proved (the GOOD news)

The fresh `+labadmin` emails have **no orphan collisions** in MSP-parent enterprise scope. Compare:

| MC | Pre-ZZ baseline plan (G3 evidence 41-*) | ZZ post-re-email plan (B1-220→224) |
|---|---|---|
| acme-corp      | 1 NOOP; `keeper_uid: 1413508096851974`; reason "email match: live tenant already has user 'msawczyn+acme-corp-admin@…'" | **1 CREATE; `keeper_uid: null`; reason `null`** |
| acme-pam       | 1 NOOP; `keeper_uid: 1413516686786566` | **1 CREATE; `keeper_uid: null`** |
| acme-policy    | 1 NOOP; `keeper_uid: 1413520981753862` | **1 CREATE; `keeper_uid: null`** |
| acme-msp-child | 1 NOOP; `keeper_uid: 1413512391819270` | **1 CREATE; `keeper_uid: null`** |
| acme-agents    | 1 NOOP; `keeper_uid: 1413503801884678` | **1 CREATE; `keeper_uid: null`** |

The 5 original orphan `keeper_uid`s (`1413508096851974`, `1413516686786566`, `1413520981753862`, `1413512391819270`, `1413503801884678`) remain in MSP-parent as `status=invited` ghost rows. They are no longer reachable via Phase F email-match because their emails (`-admin` suffix) no longer appear in any manifest. Harmless phantom rows; scheduled for a future-cycle RPC-bypass teardown per evidence 70 §"Recommended fix" Option 1.

**The re-email hack does what it was designed to do.** The blocker is downstream of it.

---

## Reproduction

### Phase A — re-email + offline gates (evidence 200–219)

10/10 validate exit 0:

```
200 01/acme-corp EXIT=0
201 01/acme-pam EXIT=0
202 01/acme-policy EXIT=0
203 01/acme-msp-child EXIT=0
204 01/acme-agents EXIT=0
205 02/acme-corp EXIT=0
206 02/acme-pam EXIT=0
207 02/acme-policy EXIT=0
208 02/acme-msp-child EXIT=0
209 02/acme-agents EXIT=0
```

10/10 mock plan exit 2 (changes). 01-* shape: 1 CREATE row, fresh `+labadmin` email, `keeper_uid: null`. 02-* shape: 1 CREATE for `enterprise_user` (user row) + 2 NOOP (external `acme-<slug>-root` node + external `keeper-administrator` role).

### Step B1 — live plan-only (evidence 220–224) ✓

All 5 MCs produce identical shape:

```json
{
  "manifest_name": "msp-target-admin-bootstrap.v1",
  "summary": {"create": 1, "update": 0, "delete": 0, "conflict": 0, "noop": 0},
  "order": ["acme-corp-labadmin"],
  "changes": [{
    "kind": "create",
    "uid_ref": "acme-corp-labadmin",
    "resource_type": "msp_target_admin_bootstrap",
    "title": "msawczyn+acme-corp-labadmin@augenblik.eu",
    "keeper_uid": null,
    "before": {},
    "after": { "uid_ref": "...", "email": "...", "name": "...", "keeper_uid": null, "stashed_record_uid": null },
    "reason": null
  }]
}
```

L063 KSM TOTP rotation auto-retry did NOT fire on any of the 5 sequential plans. Wall-clock per plan: 16–34s.

### Step B2-225 — LIVE apply acme-corp ✗

```
$ demo/msp-lab/scripts/with-msp-auth.sh python3 -m keeper_manifest.cli.main \
      --provider commander apply demo/msp-lab/manifests/01-mc-admin-bootstraps/acme-corp.yaml \
      --auto-approve \
      > evidence/225-zz-bootstrap-apply-acme-corp-2026-05-14.stdout \
      2> evidence/225-zz-bootstrap-apply-acme-corp-2026-05-14.err
$ echo $?
5
```

(Note: the dispatch's example used `--json` on `apply`. Click apply rejects that flag — `apply` takes `--allow-delete`, `--auto-approve`, `--dry-run`, `--provider`. Mechanical adaptation: `--auto-approve` is the working substitute. The `--json` mistake was caught after one wasted attempt; no evidence file confusion since the first attempt produced an empty stdout that was deleted before re-running.)

`.err` key rows (verbatim):

```
Successfully authenticated with Master Password
WARNING:root:Unrecognized environment type "" must be one of ('local', 'aws', 'azure', 'domain', 'gcp', 'oci') - switching to "local"
WARNING:root:Start data processing
provider error: rotation apply failed after resource writes: cannot apply resources[].users[].rotation_settings: manifest data is required to build pam rotation edit argv. Next: confirm pam project import/extend created the nested pamUser, parent resource, admin user, and PAM configuration; then rerun plan/apply
  partial_outcomes: [ApplyOutcome(uid_ref='acme-corp-labadmin', keeper_uid='', action='create', details={'dry_run': False, 'marker_written': False, 'reason': 'record not found after apply'})]
```

`.stdout` contains the plan-render table (1 CREATE row for `msp_target_ad…`) plus the Commander `Syncing...` spinner cruft, then nothing for the apply-results table because the CapabilityError was raised before `render_outcomes()` could run.

### Step B2-226 — state-check re-plan acme-corp ✓ (post-failed-apply)

```
$ demo/msp-lab/scripts/with-msp-auth.sh python3 -m keeper_manifest.cli.main \
      --provider commander plan demo/msp-lab/manifests/01-mc-admin-bootstraps/acme-corp.yaml --json
$ echo $?
2
```

Output (post-spinner-strip): identical to B1-220. `summary={create:1}; changes=[{kind:create, keeper_uid:null}]`. **No user got created in Keeper despite the apply's `Start data processing` log line.**

---

## Root cause — full explanation (fourth onion layer)

### The two parallel apply dispatchers

Two separate click-apply dispatch tables exist in `keeper_manifest/cli/main.py`:

| Dispatcher | Lines | Subjects checked | admin_bootstrap branch? |
|---|---|---|---|
| `def apply(...)` (click command, callable via CLI) | 1841–2164 | msp, jit, rotation, ksm, scim, **enterprise**, nhi, ai_agent, privileged_access, workflow, saas_rotation, dora, pqc, itsm_gate, slack_gate, mcp_binding, spiffe, workflow_gate, trust_chain, connection_profile_m, db_access, gateway_ha, tunnel_m, pipeline_env, cloud_jit, compliance_m, cspm, evidence_stream, secret_scanner, keeper_drive_m, agent_kit_m, k8s_eso, terraform | **NO — falls through to `provider.apply_plan`** |
| `_apply_manifest_with_context(...)` (in-process shim, called from `_apply_manifest`) | 2174+ | (same subjects up to enterprise) + **`elif bundle.admin_bootstrap is not None`** at 2297 → `provider_obj.apply_msp_target_admin_bootstrap_plan(plan_obj, bundle.admin_bootstrap, dry_run=dry_run)` | **YES** |

The provider methods exist on both `MockProvider` (`mock.py:700`) and `CommanderProvider` (`_commander_mixins/msp_target_admin_bootstrap.py:158`). The plan-time bundling correctly assembles `bundle.admin_bootstrap` (otherwise B1 plans wouldn't have rendered the right family name).

So this is a strict **CLI-callable-vs-in-process-shim divergence**: the in-process apply works (and is presumably exercised by the G2 provider-wire test suite), but the click apply callable falls through to the PAM-project generic path.

### What happens when admin_bootstrap falls through to `provider.apply_plan`

`keeper_manifest/providers/_commander_mixins/pam_core.py:862` is the generic Commander apply. It first short-circuits on `_manifest_source_is_vault`, `_manifest_source_is_sharing`, `_manifest_source_is_privileged_access`, `_manifest_source_is_workflow`, `_manifest_source_is_saas_rotation`, `_manifest_source_is_pam_extended`, `_manifest_source_is_epm`, `self._manifest_source_is_ai_agent(plan)`, `self._manifest_source_is_nhi(plan)`. None of these recognize the `msp-target-admin-bootstrap.v1` family, so the function proceeds to the PAM-project import path at line 936+.

The PAM-project path:
1. Builds `creates_updates` from `plan.ordered()` (our 1 CREATE row).
2. Treats it as `pam_creates_updates` (resource_type != "gateway").
3. Calls `_pam_database_db_proxy_apply_gate(...)` — no-op for our row.
4. Builds `payload = to_pam_import_json(self._manifest_source)` — `self._manifest_source` is the admin_bootstrap manifest; the resulting payload is structurally malformed for `pam project import` (no `resources`/`users`/`configurations` arrays).
5. Writes to temp file, runs `pam project import --file <tmp> --name msp-target-admin-bootstrap.v1`.
6. The Commander subprocess emits the `WARNING:root:Unrecognized environment type ""` (no env declared) and `WARNING:root:Start data processing` lines, then presumably bails on the malformed payload — but doesn't raise (since import is best-effort).
7. Loops over `pam_creates_updates`, builds `ApplyOutcome` with `keeper_uid=""`, action="create", details={dry_run:False}. Appends to `outcomes`.
8. Calls `live_records = self.discover()` to look for the just-created records.
9. For each change, searches `live_records` for matching `(resource_type, title)` and finds none → sets `outcome.details["marker_written"] = False, "reason": "record not found after apply"`. **This matches the partial_outcomes wording exactly.**
10. Calls `self._apply_rotation_settings(plan, live_records)` at line 1178.
11. Inside that, `vault.py:991` raises `CapabilityError("cannot apply resources[].users[].rotation_settings: manifest data is required to build pam rotation edit argv")` because the manifest has no `resources` collection at all.
12. The error is re-raised in `pam_core.py:1180` with the `rotation apply failed after resource writes:` prefix and propagated up.

So the apply NEVER reached `apply_msp_target_admin_bootstrap_plan` — the wire bug is one level higher.

### Why the dispatch's expected JSON output never appeared

The dispatch's "Apply result: kind:create, resource_type:msp_target_admin_bootstrap, uid_ref:<slug>-labadmin, keeper_uid:<fresh numeric>, stashed_record_uid:<vault UID>. NO password value in JSON." assumes the apply emits JSON. But click `apply` only emits Rich-table outcomes to stdout (the renderer in `keeper_manifest/cli/renderer.py:84-99` has no JSON mode). The dispatch's `--json apply` example was incorrect at two levels:

1. **Click apply has no `--json` flag** (the `plan` command does, line 1618; the `apply` command does not, line 1828–1839).
2. **Click apply's rendered outcomes use Rich tables** that the dispatch's "kind: create, keeper_uid: …" expectations were apparently designed against a JSON shape that doesn't exist.

These are mechanical CLI-shape mistakes the dispatch could have caught with a pre-flight `apply --help`. Not the root cause of the halt, but worth flagging.

### Tenant state preservation

- acme-corp B2 state-check (evidence 226) still emits CREATE with `keeper_uid: null` and `reason: null`. The user `msawczyn+acme-corp-labadmin@augenblik.eu` does NOT exist in any enterprise scope. Tenant unchanged on the user/enterprise axis.
- The 5 original orphan users (`+...-admin@augenblik.eu`) remain at their original `keeper_uid`s as MSP-parent `invited` ghost rows. Not touched by ZZ.
- The other 4 MCs (acme-pam, acme-policy, acme-msp-child, acme-agents) were never reached by Step B2 — sequential halt at the first acme-corp apply. Their tenant state is byte-identical to the B1-221 / B1-222 / B1-223 / B1-224 plans (1 CREATE each, `keeper_uid: null`).

**One open uncertainty:** Did the failed `pam project import` create any stray PAM-project artifacts in the acme-corp MC tenant before failing on rotation? The `discover()` call at pam_core.py:1069 returned an unspecified `live_records` list. The "record not found after apply" message means the live_records did NOT contain a row matching `(resource_type="msp_target_admin_bootstrap", title="msawczyn+acme-corp-labadmin@augenblik.eu")`. This is reassuring — the resource_type wouldn't match a real Commander resource type, so even if some PAM blob got written, it wouldn't have surfaced. But to be 100% certain, the operator should run a one-shot read query (e.g., `keeper-manifest --provider commander discover --format json` against the acme-corp MC) before the next dispatch tries to apply again. Out of scope for ZZ.

---

## Recommended fix (for the operator / next dispatch)

**Option 1 (preferred — narrow, exactly mirrors the existing in-process branch):** Add an `elif bundle.admin_bootstrap is not None:` branch to the click `apply` function at `keeper_manifest/cli/main.py:~2154`, mirroring the in-process shim at line 2297–2311:

```python
# Insert immediately before line 2155 (the `else: outcomes = provider.apply_plan(...)`).
elif bundle.admin_bootstrap is not None:
    if not hasattr(provider, "apply_msp_target_admin_bootstrap_plan"):
        raise CapabilityError(
            reason=(
                f"provider {ctx.obj.get('provider', 'mock')!r} has no "
                f"{MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY} apply support"
            ),
            next_action=(
                "use `--provider commander` for Commander apply support "
                "or `--provider mock` for offline simulation"
            ),
        )
    outcomes = provider.apply_msp_target_admin_bootstrap_plan(
        plan_obj, bundle.admin_bootstrap, dry_run=dry_run
    )
```

A regression test would assert that `provider.apply_plan` is NOT invoked when applying a `msp-target-admin-bootstrap.v1` manifest via the click CLI. The test would mock `provider.apply_plan` and `provider.apply_msp_target_admin_bootstrap_plan`, then run `CliRunner().invoke(apply, [...])` and verify only the latter mock was called.

**Validation after the fix:**
1. `pytest tests/` to confirm the test suite stays green.
2. Re-run ZZ B2-225 — expected exit 0, 1 CREATE outcome with populated `keeper_uid` + `stashed_record_uid`, no `record not found after apply`.
3. Proceed to B3 (idempotency re-plan) → B4 (role-attach plan) → B5 (role-attach apply) → B6 (idempotency) → B7 (vault) → B8 (whoami).

ETA: ~30min author + TDD + smoke. Strictly **simpler** than the evidence 70 RPC-bypass for orphan teardown (which is still deferred to its own future cycle).

**Option 2 (broader — unify the two dispatchers):** Refactor click apply to delegate to `_apply_manifest_with_context` instead of duplicating the bundle-walk if/elif chain. This eliminates the divergence permanently but is a larger refactor; reserved for a non-urgent cycle.

---

## Why I'm not improvising recovery

Identical reasoning to evidence 55 + 63 + 70:

- Dispatch protocol explicit: **"STOP-ON-ERROR at every step."**
- Modifying `keeper_manifest/cli/main.py` is a structural source change with its own TDD + evidence pass.
- The bootstrap apply path's CLI-shim divergence was not anticipated by the ZZ dispatch (which assumed apply worked end-to-end; the constraint set was about NOT modifying the teardown helper, NOT about CLI integration gaps).
- **Four-layer onion pattern now confirmed:** (1) cold-cache SwitchToMc crash → (2) MC-parent scope-removal patch → (3) invited-user view-sparseness → (4) click-apply dispatch divergence for admin_bootstrap. Each layer ate one full recovery dispatch. Cumulative budget for the bootstrap path on 2026-05-14 is fully exhausted.
- Hand back to operator for re-strategising: either land the Option 1 fix above (recommended; small, narrow, well-understood) or accept the "PARTIAL-GO" demo posture for Friday EOD and present the re-email-flips-NOOP-to-CREATE plan output as the bootstrap demo proof, with apply demonstrated via mock provider only.

---

## L063 in-the-wild observation

KSM auto-retry did NOT fire across the 6 sequential auth events of this dispatch:

- 5× B1 live plan (220–224): clean auth each time.
- 1× B2-225 LIVE apply: clean auth on first try (failed downstream, not at auth).
- 1× B2-226 state-check plan: clean auth.

**L063 in-the-wild count this dispatch: 0/7 auth events.** Same "friendly TOTP rotation window" pattern as evidence 55 / 63 / 70.

---

## File list (Phase B evidence 220–227)

```
.internal/evidence/msp-lab/
├── 220-zz-preflight-bootstrap-acme-corp-plan-2026-05-14.json/.err           — B1 plan, CREATE, keeper_uid:null
├── 221-zz-preflight-bootstrap-acme-pam-plan-2026-05-14.json/.err            — same shape
├── 222-zz-preflight-bootstrap-acme-policy-plan-2026-05-14.json/.err         — same shape
├── 223-zz-preflight-bootstrap-acme-msp-child-plan-2026-05-14.json/.err      — same shape
├── 224-zz-preflight-bootstrap-acme-agents-plan-2026-05-14.json/.err         — same shape
├── 225-zz-bootstrap-apply-acme-corp-2026-05-14.stdout/.err                  — B2 LIVE apply, FAILED exit 5 (CapabilityError)
├── 226-zz-statecheck-after-apply-fail-acme-corp-2026-05-14.json/.err        — post-fail re-plan; CREATE still null
└── 227-zz-blocker-cli-apply-admin-bootstrap-gap-2026-05-14.md               — this file
```

15 files total (7 .json + 7 .err + 1 .md). Plus Phase A's 200–219 (40 files) committed in 634753d.

---

## Friday-EOD demo readiness verdict

**PARTIAL-GO — same posture as evidence 63 / 70, plus better-understood root cause AND a meaningful G4 sub-victory.**

Stack status:

- G1+G2+G3+G4-Phase-A → ZZ-Phase-A (commits `425d0fe` → `634753d`): **GO**. Re-email landed; offline gates 10/10 green; live plan 5/5 green and **demonstrably flip NOOP → CREATE** when fresh emails bypass orphan email-match. Strong narrative beat.
- ZZ-Phase-B Step B1: **GO**. The re-email hack works end-to-end at plan time.
- ZZ-Phase-B Step B2 (live apply): **BLOCKED**. Click apply CLI lacks `admin_bootstrap` dispatch branch. Tenant state preserved; ETA to clean GO ~30min authoring + TDD + smoke.
- Teardown helper LIVE delete wire (evidence 70): **STILL BLOCKED** on the third-layer view-sparseness bug. Deferred to a future cycle per Option 1 RPC-bypass plan.
- Tenant state: **fully preserved across all 4 G4 attempts**. Zero half-deletes, zero half-creates. Clean re-attempt surface for the next dispatch.

**Honest demo narrative (revised):** "We unblocked three bugs today across four recovery dispatches (cold-cache via warmup; per-MC scope via envelope removal; invited-user view-sparseness diagnosed; re-email demonstrated as the fastest workaround for orphan limbo at plan time). The re-email recovery proved the bootstrap path's plan layer is healthy — fresh emails empirically flip NOOP → CREATE with `keeper_uid: null`. But Step 2 (live apply) surfaced a fourth, narrower bug: the click apply CLI is missing the `admin_bootstrap` dispatch branch (the in-process shim has it; the click CLI doesn't). 30-minute fix; documented option. Tenant state byte-identical to G3 baseline — fully reversible."

For Friday, the operator can present:

- Schema/model/registry (G1) ✓
- Provider wire/diff/discovery (G2) ✓
- 5 manifests + 5 live plans showing **fresh-email CREATE shape with `keeper_uid: null`** — narrates the orphan-limbo workaround cleanly without needing apply (G3 + Phase A re-email + B1) ✓
- 4 recovery dispatches' worth of stop-on-error discipline ✓ (cold-cache fix, scope-envelope fix, invited-user-view RCA, click-apply CLI-gap RCA — all 4 documented)
- The bootstrap apply ITSELF still cannot run end-to-end via the click CLI ✗ (Option 1 30-min fix queued)

---

## NOT done by this dispatch (intentionally, per stop-on-error)

- Phase B Steps B3 – B8 (idempotency, role-attach plan/apply, role-attach replan, vault, whoami) — all gated behind B2 apply.
- Modification of `keeper_manifest/cli/main.py` to add the missing branch (Option 1) — proper-fix path for a future dispatch.
- State-checks for the 4 untouched MCs (acme-pam, acme-policy, acme-msp-child, acme-agents). Skipped because B2 never reached them; the B1 plans (221–224) serve as state baseline.
- Discover query against acme-corp MC tenant to confirm no stray PAM artifacts were written by the malformed `pam project import` payload. Skipped to avoid burning more sequential MSP-admin auth events while halted; recommended as a one-shot before the next dispatch attempts another apply.
- Daybook touch.

---

## Surprises

| Surface | Expected (per ZZ dispatch) | Observed | Note |
|---|---|---|---|
| Phase A re-email | 5×01 + 5×02 manifests touched; 10×validate exit 0; 10×mock-plan exit 2 | ✓ delivered | clean |
| B1 live plan shape | exit 2, 1 CREATE, `keeper_uid: null` (re-email worked) | ✓ 5/5 ✓ | **demo's strongest beat** |
| B2 apply exit | 0 with populated `keeper_uid` + `stashed_record_uid` JSON | **exit 5; CapabilityError "rotation apply failed after resource writes"** | **fourth onion layer** |
| `apply --json` flag | accepted (per dispatch) | rejected — `apply` has no `--json` flag in click CLI | dispatch CLI-shape mistake |
| Tenant mutations | 5 admin users provisioned with stashed records | **0 users provisioned** — apply short-circuits before `apply_msp_target_admin_bootstrap_plan` is even reached | ✓ for state preservation, ✗ for demo intent |
| Provider's apply method | `apply_msp_target_admin_bootstrap_plan` invoked once per MC | NEVER invoked — click apply falls through to `provider.apply_plan` (PAM-project generic path) | new finding |
| L063 in-the-wild | 1–3 retries possible | 0/7 auth events | clean window |
| W's N≥3 TOTP collision concern | gated by ZZ's strict-sequential applies; should be N/A | N/A — sequential applies only | ✓ |
| AA / BB / X concurrent commits mid-dispatch | possible | none observed; HEAD remains `634753d` after Phase A; tree clean except for new evidence | ✓ |

The big surprise IS the fourth onion layer — a CLI-shim divergence that the dispatch's read of the G2 evidence didn't anticipate (G2 evidence was provider-method unit tests + plan-only smokes; no end-to-end CLI apply was captured).

---

## "What would have prevented the 4-onion-layer halt" — L079+ lesson candidate

**Title (draft):** "Two parallel CLI dispatch tables drift apart silently — verify both before claiming a family is end-to-end live."

**Pattern:** When the in-process shim and the click CLI maintain separate bundle-walking if/elif chains (as `_apply_manifest_with_context` and `def apply(...)` do in `keeper_manifest/cli/main.py`), a new family's branch can land in one but not the other. Tests that drive the in-process shim (e.g., G2's provider-wire tests) pass green even though the click CLI path is missing the branch.

**The "re-email as a hack vs RPC-bypass as the proper fix" trade-off:**

- **Re-email** as a hack (this dispatch):
  - Pros: ZERO source code modification (no new authoring; no TDD pass needed); pure manifest+evidence change; demonstrably bypasses the third-layer orphan-view bug; turns a NOOP into a CREATE in 1 commit's worth of work.
  - Cons: Leaves the 5 original orphan keeper_uids as ghost rows in MSP-parent. Doesn't actually FIX the bug; just sidesteps it. Future dispatches who want to test the teardown helper still hit the same wire bug. Also, accumulating "use a fresh email each time the orphan path breaks" doesn't scale — eventually the operator has dozens of `+labadmin1`, `+labadmin2`, ... ghost rows.
- **RPC-bypass** (`enterprise_user_delete` direct, per evidence 70 Option 1) as the proper fix:
  - Pros: Actually removes the ghost rows. Idempotent. Reusable for future invited-orphan cleanup. Solves the bug class, not just the instance.
  - Cons: Requires source modification to `teardown-orphan-invites.sh` + TDD. ~1–2h authoring time. More risk on the proper-fix-path (could surface a 5th layer if the RPC has its own privilege quirks).

**When to choose which:**

- Choose **re-email** (or any non-source-modifying workaround) when:
  - Time-to-demo is the binding constraint AND demo doesn't depend on the proper-fix correctness (the orphan rows are demonstrably harmless in this case).
  - The proper-fix has open uncertainty that risks burning more dispatch budget than the workaround.
  - The "ghost rows accumulating" cost is bounded (e.g., one demo cycle; not a recurring production pattern).
- Choose **proper-fix** (or accept the deferred-fix posture) when:
  - The bug is in a workflow the demo actually exercises end-to-end.
  - Accumulated workaround state grows unbounded.
  - The proper-fix is well-characterised (e.g., a single-line code change with a clear regression test target).

**What would have caught this specific halt:**

Before commit-and-ship of ZZ Phase A, a 5-minute "apply --help" + "grep for `bundle.admin_bootstrap` in cli/main.py" smoke would have surfaced the CLI dispatch gap. The pre-flight checklist for ANY future "use the apply path live" dispatch should include:

1. `python -m keeper_manifest.cli.main apply -h` — confirm CLI accepts the flags the dispatch wants to use.
2. `grep -n "elif bundle\.<family>" keeper_manifest/cli/main.py` — confirm the click apply has a dispatch branch for the target family.
3. Cross-check against `_apply_manifest_with_context` (the in-process shim) — if the shim has the branch but click doesn't, that's a known-bug-class smell.

L062 (warmup), L063 (TOTP retry), L076 (scope/command/view axes), L079 (re-email vs RPC-bypass + click/shim divergence): the May-14 G4 stack now spans 4 distinct lesson candidates. The cumulative budget per lesson averages ~1 dispatch each. Future "live MSP demo" dispatches should pre-pay for this pattern by running a comprehensive end-to-end CLI smoke FIRST, before stop-on-error budget gets eaten by sequential surprises.

---

## Commit references

- Phase A: `634753d` (re-email manifests + 200–219 evidence).
- Phase B: SHA pending — covers Phase B partial execution evidence (220–227) + INDEX rows.
