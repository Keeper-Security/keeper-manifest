# Known contradictions — 2026-05-14

Source-vs-docs disagreements surfaced during the 2026-05-14 doc-recon pass
(subagent P). Each entry names the contradiction, cites the exact file and
line range, and explains why it was **not** reconciled in this dispatch.
Markdown-only scope; the in-tree fixes belong in a follow-up cycle that
can safely touch `.py` / `.schema.json`.

## 1. `cli/main.py` `_MSP_COMMANDER_UNSUPPORTED_REASON` narrows to `import`, not `apply`

**Location:** [`keeper_manifest/cli/main.py:332-335`](../keeper_manifest/cli/main.py)
declares the string; [`:422-426`](../keeper_manifest/cli/main.py) raises
`CapabilityError(_MSP_COMMANDER_UNSUPPORTED_REASON)` from
`_commander_adopt_managed_companies`; [`:1752`](../keeper_manifest/cli/main.py)
echoes it to stderr in the CLI `import` path.

**Text of the reason string:**

> MSP import and adoption are not implemented on commander provider (no
> declarative ownership marker writer for managed companies; see
> docs/MSP_FAMILY_DESIGN.md)

**Apparent contradiction with live evidence:** the audit (subagent
`f1ad6ca7`, 2026-05-14 ~15:05 UTC+1) flagged this as contradicting current
MSP live evidence, where MSP `apply` is live-proven against the lab tenant
(`demo/msp-lab/evidence/INDEX.md` rows 04, 08 — 5-MC create + 5×noop
idempotent replan via `MSPAddCommand` / `MSPUpdateCommand` / `MSPRemoveCommand`).

**Why the apparent contradiction is narrower than it looks:** the
capability gate fires only inside
`_commander_adopt_managed_companies` — which the CLI dispatches from
the **`import`** verb (adopting existing tenant-side MCs into a manifest
with an ownership marker), not from `apply`. The mock provider
implements `_mock_adopt_managed_companies` for offline tests; the
Commander provider raises because no ownership-marker writer exists for
managed companies on the Commander side. MSP `apply` (CRUD on
managed companies declared in the manifest) goes through different
mixin code paths in
[`keeper_manifest/providers/_commander_mixins/`](../keeper_manifest/providers/_commander_mixins/)
and is **not** gated by this reason string.

**Possible interpretations:**

- **Intentional safety** — `adopt_managed_companies` writes an ownership
  marker the SDK uses to gate later `apply` / `delete`. Without that
  marker on the Commander side, tenant-side MCs created out-of-band by a
  human admin should not be silently absorbed.
- **Stale** — the string predates the live-apply work and the narrow
  `import`-only scope is not obvious to a reader. The reason string
  text is broad ("MSP import **and** adoption"), which can suggest a
  wider gate than the code actually enforces.

**Not fixed:** source-level reconciliation belongs in the next cycle. A
clean fix is either to (a) implement the Commander-side marker writer
(unblocks `import`), or (b) sharpen the reason string to make explicit
that `apply` is supported and only `import` is gated. Either is a `.py`
change outside doc-recon scope.

## 2. Three schema `x-keeper-live-proof.status` markers are stale

**RESOLVED 2026-05-14T15:30Z by subagent T** — all three schema markers
updated under a tightened status vocabulary (`live-proven`,
`partial-live`, `plan-only-live`, `scaffold-only`). See "Resolution
2026-05-14T15:30Z" sub-block below the table. The original problem
statement is retained as the historical record.

The schemas referenced by `PAM_PARITY_PROGRAM.md`'s inventory carry
`x-keeper-live-proof` blocks whose `status` strings no longer match the
post-2026-05-14 reality. Schemas are source files; doc-recon does not
touch them.

| Schema | Current status | Notes string | Reality |
|---|---|---|---|
| [`keeper-enterprise/keeper-enterprise.v1.schema.json:6-11`](../keeper_manifest/core/schemas/keeper-enterprise/keeper-enterprise.v1.schema.json) | `preview-gated` | "Commander validate --online and apply are not supported until a live discovery/write contract lands." | Live discovery wired in Phase E (`discover_enterprise_for_target_mc`); CREATE / invite apply live-proven 2026-05-14 (5/5 invitations issued — `demo/msp-lab/evidence/INDEX.md` row 16). UPDATE / role-attach apply wire landed but not yet live-applied (operator-gate). Honest status would be `partial` with `evidence` pointing at the MSP-lab INDEX rows; or two split status values for CREATE vs UPDATE. |
| [`msp-environment/msp-environment.v1.schema.json:6-9`](../keeper_manifest/core/schemas/msp-environment/msp-environment.v1.schema.json) | `scaffold-only` | "Registry-only; no diff/apply paths wired. See docs/MSP_FAMILY_DESIGN.md." | Live diff + apply + idempotent replan proven 2026-05-14T10:13Z (`demo/msp-lab/evidence/INDEX.md` rows 04, 08). The honest status is `supported` with `evidence` pointing at row 08 (5×noop clean replan). |
| [`msp-target-admin-bootstrap/msp-target-admin-bootstrap.v1.schema.json:6-10`](../keeper_manifest/core/schemas/msp-target-admin-bootstrap/msp-target-admin-bootstrap.v1.schema.json) | `scaffold-only` | "G1 lands schema + Pydantic model + family registry only. Provider apply wire (G2), manifests (G3), and live smoke (G4) still pending." | G2 (provider apply wire + diff + discovery) landed in commit `ecadb52` on 2026-05-14 — the notes string predates the G2 commit by hours. Plan-only live smokes (rows 36, 37) and full Commander apply wire are now in source. Honest status would be `preview-gated` with `evidence: demo/msp-lab/evidence/INDEX.md#36-37`; `scaffold-only` is only accurate for the apply path (no live apply executed yet). |

**Not fixed:** these are `.schema.json` edits. Doc-recon does not touch
source artefacts. The clean fix lands as part of the next G3/G4 cycle —
when each schema's `x-keeper-live-proof` is updated, regenerate any
matrix or docs that consume `x-keeper-live-proof.status`.

### Resolution 2026-05-14T15:30Z (subagent T)

Vocabulary tightened to four values: `live-proven`, `partial-live`,
`plan-only-live`, `scaffold-only`. New mappings:

| Schema | Old status | New status | Rationale |
|---|---|---|---|
| `keeper-enterprise.v1` | `preview-gated` | `partial-live` | CREATE apply live-proven 2026-05-14 (INDEX rows 14, 16; summaries 17 + 32). UPDATE / role-attach apply wire present in source but no live evidence yet. |
| `msp-environment.v1` | `scaffold-only` | `live-proven` | 5-MC create apply (INDEX 04) + 5xnoop idempotent replan post R2 patches (INDEX 08) — full validate + plan + apply + import path exercised against the lab tenant. |
| `msp-target-admin-bootstrap.v1` | `scaffold-only` | `plan-only-live` | Plan path live-proven via INDEX 36 (CREATE), 37 (NOOP via Phase F email-match), 47 (G4 pre-flight). No successful live apply yet — G4 teardown halted at SwitchToMc cold-cache crash (INDEX 49-55); helper patched (`4d164e1` L062-pattern warmup) but no `demo/msp-lab: G4-retry` commit has landed at this dispatch's runtime, so vocabulary stays at `plan-only-live`, not `partial-live`. |

Each schema now carries an `evidence` array (replacing the legacy
`"pending"` string) and a `last_verified: "2026-05-14"` field. Companion
`notes` strings rewritten to cite live evidence and remaining gates.
Commit: `docs+schemas: reconcile x-keeper-live-proof markers + CAPABILITY_STATUS count`.

## 3. `CAPABILITY_STATUS.md` family inventory line — historical note

**Superseded 2026-05-14** — subsequent doc passes and the drop-design cleanup
branch moved the registry to **51** `SCHEMA_RESOURCE_BY_FAMILY` keys and
rewrote the family inventory paragraph accordingly. The stale quote block
below is retained only as audit archaeology.

**Location (historic):** [`docs/CAPABILITY_STATUS.md`](../docs/CAPABILITY_STATUS.md) before cleanup:

> 51 families registered … (historic inventory line before drop-design cleanup).

**Reality (post cleanup):** **51** families registered; posture surfaces are
`keeper-manifest report` verbs — no manifest `schema:` registration.
[`docs/CAPABILITY_STATUS.md:19`](../docs/CAPABILITY_STATUS.md) also cites a
single MSP live proof against MC 327419 from earlier `COMMANDER.md`
work; the 2026-05-14 multi-MC live applies + idempotent replan
(`demo/msp-lab/evidence/INDEX.md` rows 04, 08) are not yet reflected.

**Follow-up:** none required for the family-count line — `CAPABILITY_STATUS.md`
inventory paragraph now tracks **51** registered families in sync with
`SCHEMA_RESOURCE_BY_FAMILY`.

## 4. `docs/CAPABILITY_MATRIX.md` is auto-generated and is not a per-family matrix

**Location:** [`docs/CAPABILITY_MATRIX.md`](../docs/CAPABILITY_MATRIX.md)
header: "Generated by `scripts/sync_upstream.py`. Do not hand-edit.
Regenerate on every upstream bump."

**Apparent contradiction with reader expectations:** the README, AGENTS.md,
and the audit dispatch text all reference `CAPABILITY_MATRIX.md` as if it
were the per-family `validate` / `plan` / `apply` matrix. It is not — it
is an upstream Commander surface snapshot (PAM verbs, vault verbs,
enterprise verbs, etc.) used by `sync_upstream.py` to keep the SDK
aligned with Commander's pin (`6574827c` as of generation).

**Reality (matrix that the README/AGENTS readers actually want):**
[`docs/KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../docs/KEEPER_MANIFEST_CAPABILITY_MATRIX.md)
— the per-family table.

**Reconciled in this dispatch:** SCAFFOLD.md and AGENTS.md both now
explicitly note `CAPABILITY_MATRIX.md` is the upstream snapshot and
point readers at `KEEPER_MANIFEST_CAPABILITY_MATRIX.md` for the
per-family matrix. README still references `CAPABILITY_STATUS.md` for
support claims (correct), and the per-family matrix link in README is
already `KEEPER_MANIFEST_CAPABILITY_MATRIX.md` (line 117 of README).

## 5. `docs/CAPABILITY_MATRIX.md` was generated 2026-05-13 against Commander pin `6574827c`

**Location:** [`docs/CAPABILITY_MATRIX.md:1-5`](../docs/CAPABILITY_MATRIX.md):

> Capability Matrix — Commander 6574827c (detached). Generated by
> `scripts/sync_upstream.py`. Do not hand-edit. Regenerate on every
> upstream bump. _Generated at 2026-05-13T19:28:47+00:00._

The 2026-05-14 work added no new upstream Commander surfaces (the work
was all manifest-side: family registration, diff engine, provider
mixin, apply wire). So this snapshot is **not** out of date relative to
the upstream pin — it is consistent with the `.commander-pin`
(`6574827c`). No fix needed; noted here in case a reader expects a
2026-05-14 regeneration.

---

## Out of scope for this registry

The following classes of contradiction were **not** searched for in this
pass:

- Test-vs-source contradictions (e.g. a test that pins behaviour the
  source no longer implements) — would require running the suite.
- Example-manifest-vs-schema contradictions
  (`examples/**/*.yaml` validity under current schemas).
- Cross-package contradictions (e.g. `keeper-manifest-mcp-server/`
  README claims vs main CLI behaviour).
- `~/.cursor-daybook-sync/JOURNAL.md` — sibling subagent `cf95be4b`
  territory.

If a future doc-recon dispatch expands scope, those should be the next
targets.
