# Dogfooding test matrix design — 2026-05-14

Authored: subagent-X-2026-05-14
Companion: [`keeper-manifest-dogfood-gap-audit-2026-05-14.md`](keeper-manifest-dogfood-gap-audit-2026-05-14.md)
Lab inventory: [`demo/msp-lab/SCAFFOLD.md`](../../demo/msp-lab/SCAFFOLD.md)
Family inventory: [`docs/CAPABILITY_STATUS.md`](../CAPABILITY_STATUS.md)

## Dogfood flywheel framing

> Every test case is one declarative manifest.
> Every coverage gap is a candidate keeper-manifest improvement.
> Every improvement enables the next test case.

This is the operator's framing applied to the keeper-manifest demo
lab. Translated into mechanics:

1. **Surface a persona** the matrix wants to exercise (e.g. "an
   end-user inside `acme-corp` who consumes a KSM app").
2. **Try to author it as a manifest.** If today's families cover it,
   ship the manifest. If they don't, file a gap.
3. **Each gap becomes a keeper-manifest issue** — extension to an
   existing family, new sibling family, new CLI verb, or schema
   ergonomics fix.
4. **Each gap closure unblocks the next persona** and the next
   round of dogfooding.

The forcing function: a single dispatch (this one) authors ten
personas across five MCs. The audit (`gap-audit-2026-05-14.md`)
catalogues 8 gaps that surfaced. Subsequent dispatches close the
gaps in priority order ([§Recursive flywheel](#recursive-flywheel-recommendation)).

## 10-persona test matrix

| # | MC slug | Persona slug | Email | Intended role | Authored role today | KSM app | OTAT | Primary test surface(s) |
|---|---|---|---|---|---|---|---|---|
| 1 | acme-corp       | corp-power-user  | `msawczyn+acme-corp-power@augenblik.eu` | Keeper Administrator | Keeper Administrator (external) | `corp-power-ksm`     | `corp-power-otat`     | enterprise-user CRUD + role attach + KSM SDK from admin identity |
| 2 | acme-corp       | corp-end-user    | `msawczyn+acme-corp-end@augenblik.eu`   | (no role)            | (none)                          | `corp-end-ksm`       | `corp-end-otat`       | end-user vault, KSM consumer, sharing-report read |
| 3 | acme-pam        | pam-operator     | `msawczyn+acme-pam-op@augenblik.eu`     | Privileged Manager   | Keeper Administrator (placeholder, gap-F) | `pam-operator-ksm`   | `pam-operator-otat`   | keeper-pam-extended.v1, pam-connection-profile.v1, KCM session |
| 4 | acme-pam        | pam-rotator      | `msawczyn+acme-pam-rot@augenblik.eu`    | (no role)            | (none)                          | `pam-rotator-ksm`    | `pam-rotator-otat`    | keeper-saas-rotation.v1, rotation-policy.v1 |
| 5 | acme-policy     | policy-enforcer  | `msawczyn+acme-policy-enf@augenblik.eu` | Compliance Officer   | Keeper Administrator (placeholder, gap-F) | `policy-enforcer-ksm`| `policy-enforcer-otat`| keeper-policy.v1 enforcement, compliance-bundle.v1 emission |
| 6 | acme-policy     | policy-end-user  | `msawczyn+acme-policy-end@augenblik.eu` | (no role)            | (none)                          | `policy-end-user-ksm`| `policy-end-user-otat`| breach-watch read, sharing-report read |
| 7 | acme-msp-child  | child-admin      | `msawczyn+acme-child-adm@augenblik.eu`  | Keeper Administrator | Keeper Administrator (external) | `child-admin-ksm`    | `child-admin-otat`    | nested keeper-enterprise.v1, nested msp-environment.v1 lane |
| 8 | acme-msp-child  | child-user       | `msawczyn+acme-child-end@augenblik.eu`  | (no role)            | (none)                          | `child-user-ksm`     | `child-user-otat`     | nested vault end-user |
| 9 | acme-agents     | agent-bot        | `msawczyn+acme-agent-bot@augenblik.eu`  | (no role)            | (none)                          | `agent-bot-ksm`      | `agent-bot-otat`      | NHI-style KSM SDK, vault read |
|10 | acme-agents     | agent-rotator    | `msawczyn+acme-agent-rot@augenblik.eu`  | (no role)            | (none)                          | `agent-rotator-ksm`  | `agent-rotator-otat`  | rotation SDK, agentic automation |

Persona email convention: `msawczyn+<mc-suffix>-<persona-suffix>@augenblik.eu`.
The `+<...>` subaddress ensures the MSP admin's single inbox can
disambiguate all 10 personas without provisioning extra mailboxes.

Reasoning behind 10 personas:
- 2 personas per MC keeps the test matrix balanced — one role-bearing
  ("power") + one no-role ("end-user") per MC.
- 5 MCs × 2 = 10 active test users; combined with the 5 existing MC
  admins from tier 01, the lab now exercises **15 distinct
  enterprise users** across 5 MCs.
- Acme-pam carries pam-operator + pam-rotator (PAM-themed); acme-policy
  carries policy-enforcer + policy-end-user (compliance-themed);
  acme-agents carries agent-bot + agent-rotator (NHI-themed). Each MC's
  persona pair reflects its scenario.

## Manifest tiers

| Tier | Directory | Family | Per-MC count | Purpose |
|---|---|---|---|---|
| **04** | `04-mc-test-users/`     | `msp-target-admin-bootstrap.v1` | 5 manifests, 2 admin_bootstraps[] rows each | Provision 2 active enterprise users per MC via `CreateEnterpriseUserCommand` |
| **05** | `05-mc-test-user-roles/`| `keeper-enterprise.v1`          | 5 manifests, 0–1 user rows each            | Attach Keeper Administrator role to the role-receiving persona via Phase F email-secondary-key match |
| **06** | `06-mc-test-ksm-apps/`  | `keeper-ksm.v1`                 | 5 manifests, 2 apps + 2 OTATs each         | Bootstrap per-persona KSM app + first-use OTAT |

**Apply order** (deferred in this dispatch — see §Friday-EOD posture):

```text
00-msp-environment.yaml                  ← already applied
01-mc-admin-bootstraps/<mc>.yaml         ← G4-retry pending
02-mc-admin-roles/<mc>.yaml              ← operator-gated
04-mc-test-users/<mc>.yaml               ← THIS DISPATCH (apply held)
05-mc-test-user-roles/<mc>.yaml          ← THIS DISPATCH (apply held)
06-mc-test-ksm-apps/<mc>.yaml            ← THIS DISPATCH (apply held; gap-A + gap-B blockers)
```

Tier 04 must apply before tier 05 (Phase F email match needs the
user to exist in tenant). Tier 05 must apply before tier 06 if
gap-D ships (KSM app `owner_user_uid_ref` requires the user). Until
then tier 06 can apply at any point in MSP-admin scope.

## Family coverage map

How many DIRECT families does the matrix exercise in plan/apply path?

| Family | Tier | Verb dogfooded | Personas covered |
|---|---|---|---|
| `msp-target-admin-bootstrap.v1` | 04 | CREATE (10 rows) | All 10 |
| `keeper-enterprise.v1`          | 05 | external NOOP (2/MC) + UPDATE (1/role-receiving persona, 4 total) | 4 of 10 receive role; 10 of 10 referenced via email |
| `keeper-ksm.v1`                 | 06 | KsmApp CREATE (10) + KsmToken CREATE (10) | All 10 |

**3 DIRECT families** exercised. Plan-side coverage: 100% across all
3 families' offline (mock) lanes. Live-apply coverage: see
[Friday-EOD posture](#friday-eod-posture) below.

TARGET surface families (not directly authored in this matrix; tier
06 KSM apps are intended consumers):

| Family | Status | Persona that would consume |
|---|---|---|
| `keeper-vault.v1` | supported | corp-end-user, child-user (vault read flows) |
| `keeper-vault-sharing.v1` | supported | corp-power-user (folder share read flows) |
| `keeper-pam-extended.v1` | preview | pam-operator |
| `pam-connection-profile.v1` | semi-public | pam-operator |
| `keeper-saas-rotation.v1` | supported | pam-rotator, agent-rotator |
| `rotation-policy.v1` | supported | pam-rotator |
| `keeper-policy.v1` | supported (non-audit) | policy-enforcer |
| `compliance-bundle.v1` | supported | policy-enforcer |

8 TARGET families have at least one matrix persona positioned to
exercise them in follow-up dispatches.

## Authoring conventions

- **Slug → email**: `<persona-slug>` → `msawczyn+<mc-slug>-<short>@augenblik.eu`.
  Each persona's `<short>` is unique within its MC (e.g.
  `power`/`end`, `op`/`rot`, `enf`/`end`, `adm`/`end`,
  `bot`/`rot`).
- **Slug → uid_ref**: `<persona-slug>` is reused verbatim as the
  manifest `uid_ref` so cross-tier references stay symbolic.
- **Slug → KSM app uid_ref**: `<persona-slug>-ksm`.
- **Slug → OTAT uid_ref**: `<persona-slug>-otat`.
- **Cross-tier references**: tier 05 + tier 06 reference tier 04's
  user uid_refs by symbolic name. Phase F email-secondary-key match
  resolves the symbolic name against the live tenant's
  `user.<keeper_uid>` after tier 04 applies.

## Mock-plan summary (this dispatch)

15 mock plans landed at evidence rows 135-149. Aggregate shape:

| Tier | MCs | Per-MC summary | Aggregate |
|---|---|---|---|
| 04 (users)    | 5/5 | `{create:2,noop:0}`           | 10 CREATE rows total |
| 05 (roles)    | 4/5 | `{create:1,noop:2}`           | 4 CREATE + 8 NOOP rows total |
| 05 (roles)    | 1/5 | `{create:0,noop:2}` (acme-agents — both personas non-admin) | 0 CREATE + 2 NOOP rows |
| 06 (KSM apps) | 5/5 | `{create:4,noop:0}`           | 20 CREATE rows total |

**Total dogfood plan signal**: 34 CREATE + 10 NOOP = 44 plan rows
exercising the diff engine across 3 families.

15 validations exit 0 (evidence rows 120-134).
14/15 mock plans exit 2 (changes), 1/15 exits 0 (acme-agents tier 05
— ZERO CREATEs because both personas are non-admin; 2 NOOPs from
external markers; this is a **meaningful zero-change-but-non-empty
plan** that dogfoods the external-marker NOOP path even when there
are no user role attaches). Documented in
`evidence/144-x-mock-plan-acme-agents-roles-2026-05-14.json`.

## Parallel-apply considerations

W's `demo/msp-lab/scripts/parallel-mc-apply.sh` (untracked at
dispatch start, untouched here) parallelises the per-MC apply across
the 5 MCs for `02-mc-admin-roles/`. The same pattern applies to
tiers 04, 05, 06; gap-H tracks the small ergonomic improvement
(parameterise the script's tier path) so a single command runs the
whole tier-04 fan-out in parallel.

Parallelism is safe because every tier-04 / 05 / 06 manifest is
scoped to exactly one MC (`target_mc:` envelope or, for tier 06,
intended-MC documented in the YAML header — see gap-A). Mutations in
one MC do not contend with mutations in another.

## Gap audit summary

8 gaps surfaced. Detailed audit:
[`keeper-manifest-dogfood-gap-audit-2026-05-14.md`](keeper-manifest-dogfood-gap-audit-2026-05-14.md).

| Gap | Title | Severity | Difficulty |
|---|---|---|---|
| A | `keeper-ksm.v1` MC-scope envelope | CRITICAL | S |
| B | `keeper-ksm.v1` token / OTAT live apply | CRITICAL | M |
| C | `msp-target-admin-bootstrap.v1` rename / non-admin opt | MEDIUM | S |
| D | `keeper-ksm.v1` per-user app ownership binding | HIGH | M |
| E | Top-level `metadata` block on KSM + enterprise families | MEDIUM | S |
| F | Pre-flight external-role discover lane | HIGH | M |
| G | Cross-tier composability gate | LOW | L |
| H | Per-MC parallel apply tier flag | LOW | S |

**2 CRITICAL** (gap-A, gap-B) block tier-06 live apply for all 10
personas. **2 HIGH** (gap-D, gap-F) reduce persona fidelity. **4
MEDIUM/LOW** are ergonomics / readability.

## Friday-EOD posture

| Tier | Validate | Mock plan | Live plan-only | Live apply |
|---|---|---|---|---|
| 04 | 5/5 ✓ (this dispatch) | 5/5 ✓ (this dispatch) | held — would blow 120-149 budget | deferred — gated on G4-retry of tier 01 |
| 05 | 5/5 ✓ (this dispatch) | 5/5 ✓ (this dispatch; 1 zero-change-meaningful) | held — same | deferred — gated on tier 04 apply |
| 06 | 5/5 ✓ (this dispatch) | 5/5 ✓ (this dispatch) | held — same | deferred — **CRITICAL gap-A + gap-B** + gated on tier 04 apply |

**No live apply** anywhere in this dispatch (per S in-flight
constraint). Live plan-only smoke is also held — the 120-149
evidence budget is exactly filled by 15 validations + 15 mock plans
(30 prefixes × 1-2 files each = 45 files in 30 prefix slots).
Adding live plans would either exceed the budget or require
reorganising the prefix grid; deferred to a follow-up dispatch with
fresh evidence range.

Persona shipping status this dispatch:
- **10/10 personas authored** as declarative manifests across 3 tiers.
- **0/10 personas applied** to live tenant.
- **8/10 personas** can apply cleanly once tier 01 G4-retry lands +
  apply ordering is followed (the 2 deferred = pam-operator +
  policy-enforcer waiting on gap-F for fidelity to their conceptual
  external roles; today they would receive Keeper Administrator as a
  placeholder).
- **0/10 personas' tier-06 KSM apps + OTATs** can apply cleanly until
  gap-A + gap-B close.

## Recursive flywheel recommendation

Three follow-up dispatches that graduate the next tier of personas
and close the most impactful gaps (operationalised "to improve and
build to improve and build"):

### Dispatch Y₁ — CLOSE-CRITICAL (highest priority)

**Goal.** Close gap-A + gap-B in a single keeper-ksm.v1 family slice.

**Scope.**
- Schema: add `target_mc` (oneOf int|string|null) at top level of
  `keeper-ksm.v1`.
- Provider mixin: wrap `apply_keeper_ksm_plan` in
  `_with_mc_context(manifest.target_mc, …)`.
- Token apply wire: add Commander `secrets-manager client add` /
  SDK `add_v5_client` invocation behind `apply_keeper_ksm_plan` for
  `tokens[]` rows.
- Tests: family parity tests + 6 new tests (target_mc target
  resolution, token CREATE happy path, token NOOP shape, token
  CONFLICT shape, MC-scope round trip, MSP-parent fallback when
  `target_mc: null`).
- Evidence: re-run tier 06 mock plan + live plan against acme-corp
  + live apply on a single persona (corp-power-user) end-to-end.

**Persona graduation.** All 10 personas' tier-06 manifests become
applyable.

### Dispatch Y₂ — USER-FAMILY-RENAME (medium priority)

**Goal.** Close gap-C. Decouple "user provision" from
"admin-role default".

**Scope.**
- Option (recommended): add row-level `admin: bool = true` to
  `msp-target-admin-bootstrap.v1`. When `true`, apply path chains
  the Keeper Administrator role attach inline (collapsing tiers 04
  + 05 into one for admin personas). When `false`, just provisions
  the user.
- Update tiers 04 + 05 to use the new flag. Re-author the matrix:
  `04-mc-test-users/` becomes the only user-provision tier;
  `05-mc-test-user-roles/` shrinks to non-default-role attaches
  only.
- Rename family to `msp-target-user-bootstrap.v1` (keep old alias).
- Tests + re-evidence the matrix tier-04/05 plan shape.

**Persona graduation.** Tier 04 + 05 collapse from 10 manifests to
~5 for the matrix; operator narration becomes coherent.

### Dispatch Y₃ — PERSONA-FIDELITY (medium priority)

**Goal.** Close gap-F + gap-D so pam-operator and policy-enforcer
land on their CONCEPTUAL roles, and so KSM apps land owned by the
right persona.

**Scope.**
- New CLI verb: `keeper-manifest report external-roles --target-mc <id> [--json]`
  using existing `discover_enterprise_for_target_mc` plumbing.
- New CLI verb: `keeper-manifest report enterprise-users --target-mc <id> [--json]`
  for cross-tier user uid_ref discovery.
- Schema: add `owner_user_uid_ref` to `keeper-ksm.v1` apps[] rows.
- Provider apply wire: KSM app create + immediate ownership
  transfer to the named user.
- Re-author tiers 05 + 06 with the new fields. Apply on a single
  MC (acme-pam) end-to-end as evidence.

**Persona graduation.** pam-operator + policy-enforcer get their
conceptual roles. All KSM apps land under the right persona's
vault.

### (Optional) Dispatch Y₄ — POLISH

**Goal.** Close gap-E + gap-H.

**Scope.**
- Schema: add `metadata: {type:object, additionalProperties:true}`
  to `keeper-ksm.v1` and `keeper-enterprise.v1` top level.
- Re-author tiers 05 + 06 to use top-level `metadata:` blocks
  instead of YAML comments. Drift-watch + audit emitter pick up the
  metadata.
- `parallel-mc-apply.sh`: add `--tier <NN>` flag.

Persona-graduation-neutral. Quality-of-life uplift for operators
and downstream agents.

### What about gap-G?

Gap-G (cross-tier composability gate) is parked for a deeper
"manifest set" abstraction. Not on the recursive-flywheel critical
path; would need a separate design exploration dispatch first.
