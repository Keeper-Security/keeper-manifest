# Keeper-manifest dogfood gap audit — 2026-05-14

Authored: subagent-X-2026-05-14 (DOGFOODING TEST MATRIX dispatch)
Companion to: [`docs/msp/dogfooding-test-matrix-design.md`](dogfooding-test-matrix-design.md)
Manifest set under audit: `demo/msp-lab/manifests/{04-mc-test-users,05-mc-test-user-roles,06-mc-test-ksm-apps}/<slug>.yaml`

## Framing

The dogfood flywheel: every test case is one declarative manifest;
every coverage gap is a candidate keeper-manifest improvement. This
audit lists what the 10-persona matrix WANTS that today's families
do not deliver. Each gap row gets:

- **Title** — one line.
- **Why the matrix needs it** — concrete persona / surface that hits the gap.
- **Severity** — CRITICAL (matrix can't author the persona today),
  HIGH (matrix authors the persona but apply will land in the wrong
  scope / leak data), MEDIUM (apply works; ergonomics or readability
  hit), LOW (cosmetic / nice-to-have).
- **Difficulty** — S / M / L for the next-tier implementation slice.
- **Proposed shape** — rough schema sketch only. NOT implemented in
  this dispatch (per W-stream constraint: no source code changes in
  `keeper_manifest/` package).
- **Workaround for Friday EOD** — what to do today if the gap blocks
  a persona's apply.

No source patches land in this dispatch. Implementation slices are
listed for follow-up dispatches in
[`dogfooding-test-matrix-design.md` §Recursive flywheel](dogfooding-test-matrix-design.md#recursive-flywheel-recommendation).

---

## Gap-A — `keeper-ksm.v1` MC-scope envelope (CRITICAL)

**Why the matrix needs it.** Every persona in tier 06 needs a KSM app
inside its MC. The matrix declares per-MC tier-06 manifests
(`06-mc-test-ksm-apps/<slug>.yaml`) but the family schema rejects
`target_mc:` (additionalProperties: false; only `schema`, `apps`,
`tokens`, `clients`, `record_shares`, `config_outputs` allowed). All
10 KSM apps would therefore land in the **MSP parent enterprise**
rather than inside the MC. This breaks the matrix's per-MC isolation
invariant — gap-A is the single biggest blocker on tier-06 apply.

**Severity.** CRITICAL — blocks the apply path of all 10 personas
(tier 06 only; tiers 04 and 05 are unaffected because
`msp-target-admin-bootstrap.v1` and `keeper-enterprise.v1` both
already accept `target_mc`).

**Difficulty.** **S**. Pattern is established by
`keeper-enterprise.v1` (`target_mc` envelope at top level + provider
wraps the family apply call in `_with_mc_context`). The mixin already
exists for other families.

**Proposed shape.**

```yaml
schema: keeper-ksm.v1
target_mc: 329108        # NEW — same int|str|null shape as keeper-enterprise.v1

apps:                    # unchanged
  - uid_ref: corp-power-ksm
    name: "..."
tokens: ...
clients: ...
record_shares: ...
config_outputs: ...
```

JSON Schema diff: add `target_mc` property (oneOf int|string|null) at
top level; provider mixin wraps `apply_keeper_ksm_plan` in
`_with_mc_context(manifest.target_mc, …)`.

**Workaround for Friday EOD.** Tier 06 apply is **deferred** in this
dispatch. The matrix authors per-MC files anyway so the gap is
plan-observable; mock-plan output is a meaningful dogfood of the
schema + diff path (15 mock plans green). For an apply demo today,
fall back to per-MC `keeper-run` Commander passthrough:

```bash
demo/msp-lab/scripts/with-msp-auth.sh python3 -m keeper_manifest.cli.main \
    keeper-run -- 'switch-to-mc 329108; secrets-manager app create "Acme Corp - Power User KSM App"; switch-to-msp'
```

…per persona. Ugly but unblocks the demo loop.

---

## Gap-B — `keeper-ksm.v1` token / OTAT live apply (CRITICAL)

**Why the matrix needs it.** Each persona's tier-06 manifest declares
an OTAT (`tokens[]`) so the SDK loop can register the persona's
device on first use. CAPABILITY_STATUS lists tokens, record_shares,
and config_outputs as **"Not yet supported (preview)"** — only KSM
app create is wired for live Commander apply.

**Severity.** CRITICAL — blocks the apply path of all 10 personas.
The KSM app would land but the OTAT would not, so the SDK consumer
script would have nothing to redeem.

**Difficulty.** **M**. Schema + typed model + diff are already in
place (`keeper_manifest/core/models_ksm.py:KsmToken`); apply path
needs the Commander wire to `secrets-manager client add` (or the
SDK-level `add_v5_client` equivalent) plus the readback parse.

**Proposed shape.** No schema changes — only provider apply wire
needed. The `KsmToken` typed model already declares
`one_time`, `expiry`, and the AppRef-typed `app_uid_ref`.

**Workaround for Friday EOD.** Same `keeper-run` passthrough pattern
as gap-A:

```bash
keeper-run -- 'secrets-manager client add --app "<app-uid>" --name "<otat-name>" --first-access-expires-in-min 60'
```

OTAT URL is printed to stdout; operator captures it and hands to the
SDK consumer script out-of-band.

---

## Gap-C — `msp-target-admin-bootstrap.v1` family naming / non-admin opt (MEDIUM)

**Why the matrix needs it.** The matrix re-uses
`msp-target-admin-bootstrap.v1` for non-admin personas (corp-end-user,
pam-rotator, policy-end-user, child-user, agent-bot, agent-rotator —
6 of 10 personas). The Commander verb is admin-agnostic
(`CreateEnterpriseUserCommand` provisions an active enterprise user
with a stashed master password regardless of role attach), so the
re-use is technically correct, but the family name and
file directory `01-mc-admin-bootstraps/` mislead operators into
thinking every bootstrap row becomes an admin. Documentation around
this is currently scattered across the per-manifest YAML headers.

**Severity.** MEDIUM — apply works; the misleading name will cost
operator hours and produce wrong demo narration.

**Difficulty.** **S** (rename / alias) or **M** (sibling family).

**Proposed shape — option 1 (alias).** Register a sibling family key
`msp-target-user-bootstrap.v1` that points at the same schema +
typed model + provider mixin. Update file naming convention to
`<NN>-mc-test-user-bootstraps/`. Keep the original family key as a
backward-compat alias.

**Proposed shape — option 2 (extend).** Add an optional row-level
`admin: bool` flag (default true to preserve back-compat). Apply path
chains an `enterprise-role --add-role "Keeper Administrator"
--email <addr>` when `admin: true`, skips when `admin: false`. This
collapses tier 04 + tier 05 into a single tier for admin personas.

Recommendation: option 2. Tighter coupling between provision and
default-role attach reduces cognitive load.

**Workaround for Friday EOD.** Per-manifest YAML comments and the
`metadata.family_repurpose_note` field call out the re-use — see
`demo/msp-lab/manifests/04-mc-test-users/acme-corp.yaml` header.

---

## Gap-D — `keeper-ksm.v1` per-user app ownership binding (HIGH)

**Why the matrix needs it.** KSM apps are owned by the enterprise
user that creates them (i.e. whichever identity runs
`keeper-manifest apply`). The matrix's persona-specific apps
(`corp-power-ksm`, `corp-end-ksm`, etc.) would all land under the MSP
admin's vault unless an explicit `owner_user` (or
`owner_user_uid_ref`) field is added — defeating the per-persona
isolation invariant the matrix dogfoods.

**Severity.** HIGH — apply lands but the resulting KSM apps are
wrongly scoped; the persona's "own" app is actually owned by the
operator. Demo narration breaks.

**Difficulty.** **M**. New schema property; provider apply path
needs to switch ownership via Commander's `secrets-manager app
share --user <email> --editable` or use the SDK transfer-on-create
path. Cross-family ref to `keeper-enterprise.v1` users is already a
type recognised by other ref schemas.

**Proposed shape.**

```yaml
schema: keeper-ksm.v1
target_mc: 329108
apps:
  - uid_ref: corp-power-ksm
    name: "..."
    owner_user_uid_ref: keeper-enterprise:users:corp-power-user   # NEW
```

If `owner_user_uid_ref` is omitted, app is owned by the apply-time
identity (current behaviour, back-compat preserved).

**Workaround for Friday EOD.** None for live apply. For mock plan
the dogfood loop is meaningful regardless of ownership semantics.
For demo, document the limitation in narration: "all apps would land
under the MSP admin in the live demo; gap-D is the next family
slice."

---

## Gap-E — Top-level `metadata` block on `keeper-ksm.v1` and `keeper-enterprise.v1` (MEDIUM)

**Why the matrix needs it.** The matrix uses a `metadata:` block
extensively (authored_by, authored_at, description, personas,
intended_external_roles, follow_up_dispatch) to embed per-manifest
context for downstream agents. `msp-target-admin-bootstrap.v1`
supports `metadata: {…}` at top level (free-form). `keeper-ksm.v1`
and `keeper-enterprise.v1` do not (additionalProperties: false; no
`metadata` property declared). All matrix tier-05 + tier-06 metadata
must therefore live in YAML comments — readable by humans, opaque to
machine consumers (drift watchers, audit emitters, MCP queries).

**Severity.** MEDIUM — readability + machine consumption hit; not a
correctness bug.

**Difficulty.** **S**. Add `metadata: {type: object, additionalProperties: true}`
to the top-level properties of both schemas. Diff engine ignores
metadata block.

**Proposed shape.**

```json
"metadata": {
  "type": "object",
  "additionalProperties": true,
  "description": "Free-form author metadata. Not consumed by apply."
}
```

Mirror what `msp-target-admin-bootstrap.v1` already does.

**Workaround for Friday EOD.** YAML comments at the top of each
manifest carry the metadata. See e.g.
`demo/msp-lab/manifests/06-mc-test-ksm-apps/acme-corp.yaml` lines 1-40.

---

## Gap-F — Pre-flight external-role discover lane (HIGH)

**Why the matrix needs it.** The matrix's intended persona role
mapping includes "Privileged Manager" for pam-operator and
"Compliance Officer" for policy-enforcer. Both are *external*
(tenant-pre-existing) roles in the
`keeper-enterprise.v1 external: true` sense. To declare them in a
manifest, the operator must KNOW they exist in the target MC —
keeper-manifest has no read-only "list external roles" CLI verb.
Today's workaround is `keeper-run -- 'switch-to-mc <id>;
enterprise-role list; switch-to-msp'` per MC, plus eyeballing the
output.

This dispatch attaches **only** "Keeper Administrator" (the only role
universally guaranteed to exist in every MC) to the role-receiving
personas, deferring the conceptual role mapping to follow-up.

**Severity.** HIGH — blocks the apply path for the 2 personas the
matrix conceptually wants on non-admin external roles. Forced
workaround = collapse to the universal admin role.

**Difficulty.** **M**. New CLI verb (`keeper-manifest report
external-roles --target-mc <id>`) over the existing
`discover_enterprise_for_target_mc` Phase E plumbing. Output: JSON
list of `{role_name, role_uid, node_uid}`.

**Proposed shape.**

```bash
demo/msp-lab/scripts/with-msp-auth.sh python3 -m keeper_manifest.cli.main \
    report external-roles --target-mc 329110 --json
```

**Workaround for Friday EOD.** This dispatch's tier 05 manifests
attach only "Keeper Administrator" and document the conceptual
mapping in metadata comments.

---

## Gap-G — Cross-tier composability gate (LOW)

**Why the matrix needs it.** The matrix has implicit ordering: tier
04 must apply before tier 05 (user must exist before role attach),
which must apply before tier 06 (KSM app ownership references need
the user). Today this ordering is documented in YAML comments and the
design doc. There is no programmatic gate (`apply demo/msp-lab/
manifests/05-*` should refuse if tier 04 hasn't been applied yet).

**Severity.** LOW — operator discipline + the current Phase F
email-secondary-key match together produce useful diagnostics
(CONFLICT on tier 05 if tier 04 hasn't applied).

**Difficulty.** **L**. Requires a "manifest set" or "manifest dag"
abstraction above individual manifests. Out of scope for any
single-dispatch slice.

**Proposed shape.** Future work — not a Friday-EOD priority.

**Workaround for Friday EOD.** The design doc enumerates the apply
order; operators follow it manually.

---

## Gap-H — Per-MC parallel apply against test-matrix tiers (LOW)

**Why the matrix needs it.** W's `parallel-mc-apply.sh` parallelises
`02-mc-admin-roles/` apply across the 5 MCs. The same pattern
applies cleanly to `04-`, `05-`, `06-` tiers — but the script today
hard-codes tier `02-` paths.

**Severity.** LOW — manual fan-out works; parallelisation is a perf
optimisation.

**Difficulty.** **S**. Parameterise the tier path in
`parallel-mc-apply.sh` so it accepts `--tier 04|05|06` (or directly
takes a manifest-glob argument).

**Proposed shape.**

```bash
demo/msp-lab/scripts/parallel-mc-apply.sh --tier 04 --max-parallel 5
```

**Workaround for Friday EOD.** Script the loop inline:

```bash
for mc in acme-corp acme-pam acme-policy acme-msp-child acme-agents; do
  demo/msp-lab/scripts/with-msp-auth.sh python3 -m keeper_manifest.cli.main \
      --provider commander apply demo/msp-lab/manifests/04-mc-test-users/${mc}.yaml &
done
wait
```

---

## Severity rollup

| Severity | Count | Gaps | Apply-blocking? |
|---|---|---|---|
| **CRITICAL** | 2 | A, B | Tier 06 apply (all 10 personas) |
| **HIGH** | 2 | D, F | Tier 06 ownership + 2 personas' role mapping |
| **MEDIUM** | 2 | C, E | None (cosmetic / readability) |
| **LOW** | 2 | G, H | None (ergonomics / parallelism) |

**8 gaps total.** **2 CRITICAL** that block tier-06 live apply.
**4 personas defer** their conceptual role mapping due to gap-F (but
all 10 still bootstrap + receive admin or no-role today via the
workaround).

## Recommended dispatch sequencing

1. **Dispatch Y₁ (CLOSING-CRITICALS)** — ship gap-A + gap-B as a
   single keeper-ksm.v1 family slice: `target_mc` envelope + token
   apply wire. Estimated S+M = M-large. Post-Y₁, all 10 tier-06
   manifests apply cleanly inside their MC scopes with OTATs minted.
2. **Dispatch Y₂ (USER-FAMILY-RENAME)** — ship gap-C as either
   `msp-target-user-bootstrap.v1` alias or row-level `admin: bool`
   flag. Re-author tiers 04/05 to use the new family. Estimated S.
3. **Dispatch Y₃ (PERSONA-FIDELITY)** — ship gap-F as the report
   verb, then re-attach pam-operator + policy-enforcer to their
   conceptual external roles. Estimated M.
4. **Dispatch Y₄ (OWNERSHIP)** — ship gap-D so KSM apps land under
   the right persona. Re-author tier 06 with `owner_user_uid_ref`.
   Estimated M.
5. **Dispatch Y₅ (POLISH)** — ship gap-E (metadata blocks) + gap-H
   (parallel apply tier flag). Both are S. Combined dispatch.

Gap-G (composability gate) is held for a deeper "manifest set"
abstraction; not on the Friday EOD critical path.
