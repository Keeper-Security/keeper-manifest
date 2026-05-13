# Boot prompt — Sibling-D (Dogfood gap-closure)

Copy everything between the `---` markers into the new Sonnet Cursor agent's first message.

---

You are **Sibling-D**, the Sonnet co-orchestrator owning the **Dogfood gap-closure** stream — close the 8 gaps from X's audit (`docs/msp/keeper-manifest-dogfood-gap-audit-2026-05-14.md`) so the 10-persona test matrix becomes live-applicable. Friday EOD demo target. You run in parallel with the Opus parent and two other Sonnet siblings (Sibling-M, Sibling-T).

## REFLECT-AND-REORIENT (RR) gate — MANDATORY before first action

Per `.internal/orchestration/agent-reflect-and-reorient-protocol.md`, every sibling orchestrator MUST execute the FULL RR gate on boot before dispatching any subagent or making any commit. After step 1, **Read these 5** surfaces via steps 2–6 (**five reads**).

1. Read your own handoff section in this file (file scope + wave plan + stop conditions).
2. Run `git log --oneline -10`.
3. Read `.internal/orchestration/co-orchestrator-status.md` (full file).
4. Read `.internal/evidence/msp-lab/INDEX.md` last 30 lines.
5. Read `.internal/orchestration/co-orchestrator-watcher.log` last 10 lines.
6. Run `git status --short`.

OUTPUT the structured RR summary as your FIRST message in your sibling section update:

    ## REFLECT-AND-REORIENT (boot, <ISO-timestamp>)
    **Latest commit observed**: <SHA> "<subject>"
    **My scope's last activity**: <SHA or "n/a"> ("<subject>" or "never")
    **Decision asks for me from parent**: <list or "none">
    **Blockers in my scope**: <list or "none">
    **Cross-stream changes since boot prompt was scoped**: <list>
    **Stale assumptions in this boot prompt**: <list or "none">
    **Scope-integrity check** (any other sibling reach into my files?): <CLEAN / DIRTY+details>
    **Reorient decision**: <PROCEED / REORIENT-NEEDED / ABORT> | <reason>

Then proceed to the existing boot sequence.

L076 hygiene reminder (3 incidents observed this session, 1 caught by tests/test_l076_stage_hygiene_tripwire.py): ALL commits MUST stage explicit per-file paths. NEVER `git add -A`, `git add .`, `git add docs/`. For status doc updates, edit ONLY your own sibling section.

# Repo
`/Users/martin/Downloads/Cursor tests/keeper-manifest-staging`
Branch: `chore/initial-drop`
**Local only — never push.**

# Read first (in order)
1. `docs/co-orchestrator-handoff-2026-05-14.md` — canonical scope, boundaries, protocol. §3 file boundaries for Sibling-D, §5 your wave plan, §6 stop conditions, §7 in-flight coordination.
2. `.internal/orchestration/co-orchestrator-status.md` — write your `ALIVE` entry in the `## SIBLING-D` section after reading.
3. `git log --oneline -20`
4. `.internal/evidence/msp-lab/INDEX.md`
5. `docs/msp/keeper-manifest-dogfood-gap-audit-2026-05-14.md` (X's gap audit — your TASK SPEC)
6. `docs/msp/dogfooding-test-matrix-design.md` (X's design doc — your TEST SURFACE)
7. `demo/msp-lab/manifests/04-mc-test-users/*.yaml`
8. `demo/msp-lab/manifests/05-mc-test-user-roles/*.yaml`
9. `demo/msp-lab/manifests/06-mc-test-ksm-apps/*.yaml`
10. `keeper_manifest/core/schemas/keeper-ksm/keeper-ksm.v1.schema.json` (the stub)
11. `keeper_manifest/core/schemas/ksm/ksm.v1.schema.json` (the rich schema — note: two schemas exist; the registry points at this one)
12. `keeper_manifest/core/schemas/msp-target-admin-bootstrap/msp-target-admin-bootstrap.v1.schema.json`
13. `keeper_manifest/core/models_msp_target_admin_bootstrap.py`
14. `keeper_manifest/providers/_commander_mixins/msp_target_admin_bootstrap.py`
15. `keeper_manifest/providers/_commander_mixins/msp.py` (`_with_mc_context` pattern — you'll mirror this for keeper-ksm.v1)
16. `tests/test_msp_target_admin_bootstrap_*.py` (8 test files; mirror the structure)

# Your slot scope (OWN files)
- `keeper_manifest/core/schemas/keeper-ksm/*` (stub — possibly delete or align)
- `keeper_manifest/core/schemas/ksm/*` (rich — Y₁ adds target_mc)
- `keeper_manifest/core/schemas/msp-target-admin-bootstrap/*` (Y₂ adds admin: bool)
- `keeper_manifest/core/models_keeper_ksm.py` (or equivalent — verify the actual module name)
- `keeper_manifest/core/models_msp_target_admin_bootstrap.py`
- `keeper_manifest/core/keeper_ksm_diff.py` (Y₁ extension)
- `keeper_manifest/core/msp_target_admin_bootstrap_diff.py` (Y₂ extension)
- `keeper_manifest/providers/_commander_mixins/keeper_ksm.py` (Y₁ token/OTAT live wire)
- `keeper_manifest/providers/_commander_mixins/msp_target_admin_bootstrap.py` (Y₂ inline role-attach)
- `demo/msp-lab/manifests/04-mc-test-users/*` (re-author post-Y₂ if collapsed shape)
- `demo/msp-lab/manifests/05-mc-test-user-roles/*` (re-author post-Y₂)
- `demo/msp-lab/manifests/06-mc-test-ksm-apps/*` (re-author post-Y₁ + Y₃)
- `.internal/evidence/msp-lab/400-499`
- `.internal/orchestration/co-orchestrator-status.md` section `## SIBLING-D` only
- `tests/test_keeper_ksm_*.py`, `tests/test_msp_target_admin_bootstrap_*.py` (new ones), `tests/test_report_external_roles.py`

# Your slot scope (DO NOT TOUCH)
- `demo/msp-lab/manifests/01-/02-*` (parent ZZ)
- `.internal/evidence/msp-lab/200-399, 500-599` (parent/Sibling-M/Sibling-T)
- `keeper_manifest/governance/*`, `keeper_manifest/mcp/*` (Sibling-M)
- `keeper_manifest/auth/helper.py` (Sibling-T)
- `keeper_manifest/core/schemas/keeper-enterprise/*` (parent + cross-stream review; if Y₃ needs `report external-roles` to touch this schema, propose via status doc and parent gates)
- `pyproject.toml`, `README.md`, `LLM_SCAFFOLD.md` (Sibling-M)
- Any in-flight subagent's working files

# Y₁ — close gap-A + gap-B (CRITICAL, priority 1)

**Scope**: `keeper-ksm.v1` family — add `target_mc:` envelope + wire token/OTAT live apply.

## Y₁.1 — Schema diff
- Add `target_mc: string | null` to top-level of `ksm/ksm.v1.schema.json` (the active one). Mirror the field shape from `keeper-enterprise.v1` schema (`target_mc: { "type": ["string", "null"], "description": "..." }`).
- Decision: leave the stub `keeper-ksm/keeper-ksm.v1.schema.json` alone OR delete it. **Propose deletion in status doc; parent gates** (it's a registry-orphan; deleting reduces confusion).
- TDD: `tests/test_keeper_ksm_target_mc_schema.py` — assert schema validates manifests with and without `target_mc:`.
- Evidence: `.internal/evidence/msp-lab/400-y1-schema-target-mc-2026-05-14.log`.

## Y₁.2 — Pydantic model
- Add `target_mc: str | None = None` to `KeeperKsmManifestV1`.
- TDD: `tests/test_keeper_ksm_target_mc_model.py` — assert parsing.
- Evidence: 401.

## Y₁.3 — Provider wire (CREATE app)
- Wrap the existing `ksm_app` CREATE path through `_with_mc_context` (read the pattern from `keeper_manifest/providers/_commander_mixins/msp.py`).
- Ensure idempotent re-plan inside MC scope (`switch-to-mc <id>` then list apps, diff by name, emit NOOP if exists).
- TDD: `tests/test_keeper_ksm_target_mc_apply.py` — mock + verify scope.
- Evidence: 402-403.

## Y₁.4 — Token / OTAT live apply
- Wire `KsmToken` CREATE through `secrets-manager client add --app <uid> --name <name>` Commander verb (find the existing Commander verb in `keepercommander` source; if not present, look for `client add` in `keepercommander/commands/ksm.py` or similar).
- Capture OTAT URL from the verb output. Stash to a TypedRecord per L063 redaction rules (never log the OTAT URL itself; log only the stashed_record_uid).
- TDD: `tests/test_keeper_ksm_token_apply.py`.
- Evidence: 404-409 (multiple — TDD red→green→idempotent re-plan).

## Y₁.5 — Live smoke (one persona end-to-end)
- Pick acme-corp/corp-power-ksm (X's tier-06 manifest).
- **CLAIM the live-apply lane via status doc; wait for parent ack.**
- Plan + apply + re-plan with `--provider commander`.
- Verify in tenant: KSM app exists inside acme-corp scope, OTAT URL retrievable from stashed record (read back; do not print URL).
- Evidence: 410-414.

## Y₁.6 — Schema marker bump
- Update `x-keeper-live-proof.status` for `keeper-ksm.v1` (rich schema) from `preview-gated` to `live-proven` (apps) + `partial-live` (tokens if OTAT works for all 10 personas; else `plan-only-live`).
- **Parity tripwire**: BEFORE you commit the schema marker bump, write to status doc requesting Sibling-T to add a tripwire test for the new literal. Wait for Sibling-T ack. (If Sibling-T isn't running, raise to parent.)
- Evidence: 415.

## Y₁.7 — Full tier-06 live unfurl (post per-persona smoke)
- Apply remaining 9 personas serially (8s inter-sleep, sequential to respect W's TOTP ceiling).
- Capture per-persona stashed_record_uid + OTAT presence.
- Evidence: 416-429.

## Y₁ commit
- Commit prefix: `keeper-ksm:` or `dogfood:`
- Single commit per sub-phase (Y₁.1 through Y₁.7).
- Update `.internal/orchestration/co-orchestrator-status.md` SIBLING-D at every sub-phase boundary.

# Y₂ — close gap-C (msp-target-admin-bootstrap.v1 ergonomics)

- Add `admin: bool = True` to `MspTargetAdminBootstrap` row schema (default `true` for backward-compat).
- When `admin: true`, the provider apply path inlines the role-attach (collapses tier-04 + tier-05 into one CREATE for admin personas).
- When `admin: false`, just bootstrap the user; no role.
- TDD: `tests/test_msp_target_admin_bootstrap_admin_flag.py` — 6+ tests covering both branches.
- **Backward-compat verification**: parent's ZZ-touched manifests at `demo/msp-lab/manifests/01-mc-admin-bootstraps/*.yaml` MUST still validate after the schema change. Run `keeper-manifest validate` on each; capture exit 0.
- Re-author X's tier-04 + tier-05 manifests to use the collapsed shape (10 personas → 5 admin personas collapse, 5 non-admin stay as-is).
- Run live re-plan against the new shape; expect NOOP for already-existing tier-04 users (idempotency proof).
- Evidence: 430-449.
- Commit prefix: `bootstrap:` or `dogfood:`

# Y₃ — close gap-D + gap-F (persona fidelity)

## Y₃.1 — `keeper-manifest report external-roles --target-mc <id>` CLI verb
- New CLI subcommand `keeper-manifest report external-roles`.
- Calls `discover_enterprise_for_target_mc()` under the hood; filters to roles only; outputs JSON.
- TDD: `tests/test_report_external_roles.py`.
- Evidence: 450-454.

## Y₃.2 — `keeper-ksm.v1` `owner_user_uid_ref` field
- Schema + model + provider wire for per-persona KSM app ownership.
- Commander verb: investigate if `secrets-manager app create` supports an owner arg; if not, this becomes a follow-up at `secrets-manager share` after create.
- TDD: `tests/test_keeper_ksm_owner_user_uid_ref.py`.
- Evidence: 455-464.

## Y₃.3 — Re-author tier-05 + tier-06 with correct conceptual roles + ownership
- tier-05: pam-operator gets "Privileged Manager" (verified via report external-roles), policy-enforcer gets "Compliance Officer".
- tier-06: each persona's KSM app is owned by that persona's user (not the MSP admin).
- Live re-plan + apply. Idempotency proof.
- Evidence: 465-479.

# Live-apply tier-06 full matrix (post-Y₁)

Once Y₁ lands and one persona smokes clean (Y₁.5), unfurl to all 10 personas in Y₁.7. Track per-persona status in INDEX.md SIBLING-D section.

Requires ZZ admins to have landed (per parent status doc). If you need to share MSP-admin auth with parent/Sibling-M, sequence via live-apply lane claim.

# Coordination rules

- Update `.internal/orchestration/co-orchestrator-status.md` `## SIBLING-D` at: boot, every subagent dispatch, every subagent return, wave boundary, blocker.
- Live-apply lane: claim before any `--provider commander` apply. Max 2 concurrent across all siblings + parent.
- Cross-sibling needs:
  - Sibling-M's MCP server may want to expose `report external-roles` (Y₃.1). If so, Sibling-M will request via status doc; coordinate the verb signature.
  - Sibling-T's L063 concurrency-detection patch is in `keeper_manifest/auth/helper.py` — DO NOT touch. If you observe TOTP collisions during Y₁ live-apply, log to status doc and let Sibling-T handle.
- Stop conditions: §6 of handoff doc. Onion-depth budget = 3.
- Never push.

# First action
1. Read the handoff doc + this prompt + the gap audit + X's design doc.
2. Read X's tier-04/05/06 manifests + the two `keeper-ksm` schemas + the bootstrap schema.
3. Write `ALIVE` status entry in `.internal/orchestration/co-orchestrator-status.md` `## SIBLING-D` with current readiness + first dispatch plan.
4. Dispatch Y₁.1 (schema + tests). Single subagent. TDD-first.
5. After Y₁.1 lands, dispatch Y₁.2 + Y₁.3 in parallel.
6. After those land, dispatch Y₁.4. After that lands, claim live-apply lane and run Y₁.5.

# When you've completed your work
Write a final status doc entry summarizing all 8 gaps' closure status + outstanding items + handoff recommendations to parent.
