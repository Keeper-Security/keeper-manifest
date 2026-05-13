# Co-Orchestrator Handoff — 2026-05-14 (16:15 UK, v2 post BB+AA)

3 Sonnet sibling orchestrators (M / D / T) run in parallel with the Opus parent through Friday EOD demo target. This doc is **canonical scope + boundaries + protocol**. Each sibling reads this on boot. The parent is the gatekeeper for cross-stream synthesis, operator comms, lessons codification, and force-push.

## v2 changelog (16:15 UK)

AA + BB both returned. **Headline: DSK absorption is ~95% done already.** keeper-manifest is 60,659 LOC (LARGER than DSK at 58,446 LOC). The sibling distribution `keeper-manifest-mcp-server/` is what `user-dsk-mcp` workspace MCP server runs as. `keeper-manifest mcp serve` thin shim at `keeper_manifest/cli/main.py:4875` already dispatches to it.

Parent decisions on BB's 6 open questions:
1. **MCP architecture: KEEP SIBLING** `keeper-manifest-mcp-server/`. Do NOT create `keeper_manifest/mcp/` in-tree package. Sibling-M DD edits the sibling distribution.
2. **Family-verb scope: SUBSET OF 7** — `keeper-vault.v1`, `keeper-enterprise.v1`, `keeper-ksm.v1`, `msp-environment.v1`, `msp-target-admin-bootstrap.v1`, `keeper-pam-extended.v1`, `rotation-policy.v1`.
3. **No compat wheel** for `dsk` / `keeper_sdk`. DSK repo deleted by operator post-migration.
4. **`docs/` triage**: per-file in FF; default DROP, MERGE for technical-better, PORT for content-bearing.
5. **`apply_manifest` MCP tool: DROP.** Preserves read+propose-only invariant.
6. **`core/governance.py` collision: KEEP BOTH.** Existing stays as ownership-transfer model; new `keeper_manifest/governance/` package gets engine façade; docstrings document the distinction; L080 codifies the pattern.

The §5 wave plan below is the v2 reconciliation-not-port shape. Sibling-M's boot prompt has the full restructured CC/DD/EE/FF dispatch package.

---

## 1. Why three siblings

- Opus-high cycles on dispatch-prompt drafting + return synthesis are expensive; Sonnet handles that loop well.
- Three streams are sufficiently independent (separate file scopes, separate evidence ranges, separate live-tenant interactions) to run in parallel without coordination overhead becoming greater than the speedup.
- Parent retains: operator-facing comms, architecture decisions, demo-runnability backstop (ZZ + bootstrap admins), lessons codification, force-push gate, final demo dry-run.

---

## 2. Slot allocation

| Slot | Owner | Stream | Friday EOD value |
|---|---|---|---|
| **M** | Sibling-M | **Migration sprint**: DSK absorption into keeper-manifest. Wave 2 (CC governance port + DD MCP server + EE pyproject/install + FF README/LLM_SCAFFOLD polish) → Wave 3 (live MCP smoke + governance verb live against ZZ-bootstrapped admins). | The CLIMAX of the demo — governance engine + MCP server replacing DSK MCP. |
| **D** | Sibling-D | **Dogfood gap-closure**: Recursive flywheel from X's audit. Close gap-A (`keeper-ksm.v1` `target_mc:` envelope, S diff) + gap-B (token/OTAT live apply wire, M diff) + gap-C (`msp-target-admin-bootstrap.v1` `admin: bool` row-level flag) + gap-D (`owner_user_uid_ref`) + gap-F (`report external-roles --target-mc`). Then live-apply X's 10-persona matrix tier 06. | The BREADTH of the demo — full dogfooding, all 51 families exercised against a live MSP lab. |
| **T** | Sibling-T | **Tenant-ops + quality backstop**: L073-L079 lesson drafts; L063 concurrency-detection investigation (W's open question about retry-envelope-not-firing under parallel TOTP collisions); RPC-bypass teardown proper-fix (Z's Option 1, replacing the ZZ re-email hack); tripwire parity tests for `keeper-enterprise.v1` + `msp-target-admin-bootstrap.v1`; cross-family audit follow-ups (CapabilityError truth table, workspace/wheel schema parity, MSP unsupported reason); scraper TLS fix. Mostly read-only investigation + small targeted fixes proposed via status doc and gated by parent. | The POLISH — first-look quality when Craig opens the repo. |

---

## 3. File-scope boundaries

**Read keys**: `OWN` = sibling owns and commits. `READ` = sibling may read. `PROPOSE` = sibling may propose changes via status doc but parent commits. `NONE` = sibling must not touch.

### 3.1 Source tree (`keeper_manifest/`)

| Path | Sibling-M | Sibling-D | Sibling-T | Parent |
|---|---|---|---|---|
| `keeper_manifest/governance/*` (NEW) | **OWN** | READ | READ | review |
| `keeper_manifest/mcp/*` (NEW) | **OWN** | READ | READ | review |
| `keeper_manifest/core/schemas/keeper-ksm/*` | NONE | **OWN** | READ | review |
| `keeper_manifest/core/schemas/ksm/*` | NONE | **OWN** | READ | review |
| `keeper_manifest/core/schemas/msp-target-admin-bootstrap/*` | NONE | **OWN** | READ | review |
| `keeper_manifest/core/schemas/keeper-enterprise/*` | NONE | NONE | PROPOSE | gatekeeper |
| `keeper_manifest/core/schemas/*` (all others) | NONE | NONE | NONE | gatekeeper |
| `keeper_manifest/core/models_*.py` | NONE | **OWN** (ksm + bootstrap only) | PROPOSE | review |
| `keeper_manifest/core/manifest.py` | PROPOSE | PROPOSE | NONE | gatekeeper |
| `keeper_manifest/core/schema.py` (registry) | PROPOSE | PROPOSE | NONE | gatekeeper |
| `keeper_manifest/core/*_diff.py` | NONE | **OWN** (ksm + bootstrap only) | NONE | review |
| `keeper_manifest/providers/_commander_mixins/*` | NONE | **OWN** (ksm + bootstrap only) | PROPOSE | gatekeeper |
| `keeper_manifest/providers/commander_cli.py` | NONE | PROPOSE | PROPOSE | gatekeeper |
| `keeper_manifest/auth/helper.py` | READ | READ | PROPOSE (L063 concurrency-detection) | gatekeeper |
| `keeper_manifest/cli/main.py` | PROPOSE (new `mcp serve` subcommand) | PROPOSE (Y3 `report external-roles` subcommand) | NONE | gatekeeper |
| `tests/*` | **OWN** (new tests for governance + MCP) | **OWN** (new tests for ksm + bootstrap) | **OWN** (new tests for L063 + tripwires + RPC-bypass) | review |

### 3.2 Top-level + meta

| Path | Sibling-M | Sibling-D | Sibling-T | Parent |
|---|---|---|---|---|
| `pyproject.toml` | **OWN** (EE phase) | NONE | NONE | review |
| `README.md` | **OWN** (FF phase) | PROPOSE | PROPOSE | review |
| `LLM_SCAFFOLD.md` | **OWN** (FF phase) | PROPOSE | PROPOSE | review |
| `SCAFFOLD.md` (root) | PROPOSE | PROPOSE | PROPOSE | gatekeeper |
| `docs/*` (existing) | READ | READ | READ | review |
| `docs/migration/*` (NEW for Wave 2) | **OWN** | NONE | NONE | review |
| `docs/co-orchestrator-handoff-2026-05-14.md` | READ | READ | READ | **OWN** |
| `.internal/orchestration/co-orchestrator-status.md` | **OWN section M** | **OWN section D** | **OWN section T** | reads |

### 3.3 `demo/msp-lab/`

| Path | Sibling-M | Sibling-D | Sibling-T | Parent |
|---|---|---|---|---|
| `demo/msp-lab/manifests/01-mc-admin-bootstraps/*` | NONE | NONE | NONE | **OWN** (ZZ-touched) |
| `demo/msp-lab/manifests/02-mc-admin-roles/*` | NONE | NONE | NONE | **OWN** (ZZ-touched) |
| `demo/msp-lab/manifests/04-mc-test-users/*` | READ | **OWN** | READ | review |
| `demo/msp-lab/manifests/05-mc-test-user-roles/*` | READ | **OWN** | READ | review |
| `demo/msp-lab/manifests/06-mc-test-ksm-apps/*` | READ | **OWN** | READ | review |
| `demo/msp-lab/manifests/07-*` (NEW governance demos) | **OWN** | READ | NONE | review |
| `demo/msp-lab/manifests/99-teardown.yaml` | NONE | NONE | PROPOSE | gatekeeper |
| `demo/msp-lab/scripts/with-msp-auth.sh` | READ | READ | READ | **OWN** |
| `demo/msp-lab/scripts/parallel-mc-apply.sh` | READ | READ | READ | **OWN** |
| `demo/msp-lab/scripts/teardown-orphan-invites.sh` | NONE | NONE | **OWN** (RPC-bypass fix) | review |
| `demo/msp-lab/SCAFFOLD.md` | PROPOSE | PROPOSE | PROPOSE | gatekeeper |
| `demo/msp-lab/design/DESIGN.md` | PROPOSE | PROPOSE | PROPOSE | gatekeeper |

### 3.4 Evidence ranges (chronologically reserved)

| Range | Owner | Use |
|---|---|---|
| 200-252 | **Parent (ZZ)** | Bootstrap demo recovery via re-email. **NO other sibling appends here.** |
| 253-299 | **Parent reserve** | Future ZZ-followup or cross-stream evidence. |
| 300-399 | **Sibling-M** | Wave 2 (CC/DD/EE/FF) + Wave 3 (MCP smoke, governance live) evidence. |
| 400-499 | **Sibling-D** | Y₁/Y₂/Y₃ schema diffs, provider wire tests, tier-06 live apply evidence. |
| 500-599 | **Sibling-T** | L063 investigation, RPC-bypass teardown TDD evidence, tripwire test runs, scraper TLS evidence. |
| `.internal/evidence/msp-lab/INDEX.md` | All append in own section; **NEVER rewrite another sibling's section**; parent merges if conflict. |

### 3.5 Hands-off lists (explicit blast-radius caps)

- **ALL siblings**: must not modify `demo/msp-lab/manifests/01-/02-*` (parent owns via ZZ).
- **ALL siblings**: must not modify `.internal/evidence/msp-lab/200-252` (parent owns via ZZ).
- **ALL siblings**: must not modify other in-flight subagents' working files mid-dispatch (AA fixtures-aa-150, BB inventory docs, ZZ evidence).
- **ALL siblings**: must not force-push, must not push at all without operator instruction relayed by parent.
- **ALL siblings**: must not modify daybook surrogates (`docs/stream-*-reconcile-*.md`, lessons-bearing files) without parent gate.

---

## 4. Coordination protocol

### 4.1 Single source of truth = filesystem, not chat

There is no direct chat between siblings. Coordination happens via:
- This handoff doc (read-only after dispatch; if changes needed, sibling proposes via status doc and parent updates).
- `.internal/orchestration/co-orchestrator-status.md` (each sibling owns one section, overwrites at milestone boundaries).
- Git commit log on `chore/initial-drop` (the de-facto journal).
- Evidence files in `.internal/evidence/msp-lab/` (numbered chronologically per sibling's range).

### 4.2 Status doc cadence

Each sibling overwrites its own section in `.internal/orchestration/co-orchestrator-status.md` at:
- **Boot** (first action after reading handoff): write "ALIVE, plan loaded, dispatching wave X."
- **Subagent dispatch**: write "DISPATCHED <name> at <time>, ETA <duration>."
- **Subagent return**: write "RETURNED <name>, summary, commit SHA, next action."
- **Wave boundary**: write "WAVE-X COMPLETE; surfaces, gaps, decision asks for parent."
- **Stop / blocker**: write "BLOCKED on <reason>, need parent decision on <ask>."

### 4.3 Daybook clobber-guard (L067)

Lesson L067 from earlier today: parallel writes to a journal-like file race. Mitigation:
- Each sibling owns ONLY its own status doc section (delimited by `## SIBLING-M`, `## SIBLING-D`, `## SIBLING-T` headers).
- A sibling reading the status doc must NOT rewrite other sections.
- Parent owns the full status doc structure; if a sibling needs to expand its section, it appends within its delimiters.
- Commit hygiene: sibling commits the file with ONLY its section diff; if `git diff` shows other sections changing, sibling MUST abort the commit and re-pull.

### 4.4 Commit discipline

- All commits on `chore/initial-drop`. No new branches without parent approval.
- Each sibling commits its own work; commit message prefix identifies the sibling:
  - `migration:` (Sibling-M)
  - `dogfood:` or `keeper-ksm:` or `bootstrap:` (Sibling-D)
  - `lessons:` or `quality:` or `teardown-fix:` (Sibling-T)
- Cross-sibling file changes (e.g., Sibling-D's schema change requiring Sibling-M's MCP server update) MUST land via parent gate. Sibling MAY draft the diff and propose via status doc; parent commits.
- No `git push` ever. Local-only until operator instruction.

### 4.5 Subagent dispatch (Task tool)

Each sibling dispatches its own subagents via the `Task` tool. Each sibling's subagent ID space is independent — no collision. Subagents:
- Must respect THE SAME file-scope boundaries as their dispatching sibling.
- Must NOT modify in-flight files of other siblings' subagents.
- Must write evidence within the dispatching sibling's reserved range.
- Must commit on `chore/initial-drop` with the sibling's prefix.

### 4.6 Live-tenant gate

Live-tenant operations (any `--provider commander` apply/plan against augenblik.eu) are SEQUENCED through W's TOTP-collision finding:
- **Plan-only** live operations are safe at any concurrency (read-only).
- **Apply** live operations against MSP-admin auth: max 2 concurrent (N≥3 hits `two_factor_code_invalid` per W's pilot smoke). Each sibling that wants to live-apply MUST first claim the live-apply lane via status doc ("CLAIMING live-apply lane for <duration>"), wait for parent ack, then proceed.
- Per-MC local-admin auth (post-ZZ-bootstrap success): unlimited concurrency, but requires ZZ to have landed first.

### 4.7 Decision escalation

| Decision | Sibling decides | Parent gates | Operator gates |
|---|---|---|---|
| Wave-internal subagent dispatch | YES | — | — |
| Subagent scope refinement | YES (within slot scope) | — | — |
| Schema CREATE for OWN scope | YES | — | — |
| Schema CREATE for cross-scope | NO | YES | — |
| Provider mixin CREATE for OWN scope | YES | — | — |
| `manifest.py` / `schema.py` registry edit | NO | YES | — |
| Lessons L0NN codification | NO (drafts only) | YES (Sibling-T drafts, parent crystallizes) | — |
| `LLM_SCAFFOLD.md` / `README.md` polish | YES (Sibling-M only) | — | — |
| Live apply against augenblik.eu | NO | YES (live-apply lane claim) | — |
| Architecture pivot | NO | NO | YES |
| Force-push to Keeper-Security/keeper-manifest | NO | NO | YES |
| Friday EOD demo final assembly | NO | YES | — |

---

## 5. Wave structure

### Sibling-M wave plan (v2 — reconciliation, not port)

Full work specification in `.internal/orchestration/boot-prompts-archive/sibling-M.md`. Summary:

**WAVE 2 (parallel CC + DD + EE + FF, NO wait — BB already returned)**

- **CC — Governance façade + per-family wrappers** (NEW package `keeper_manifest/governance/` re-exporting existing `core/refusal.py` + `core/diff.py` + `policy/engine.py` substrate; 7-family `propose_*` wrappers on provider mixins; preserves `core/governance.py` ownership-transfer model). Evidence 300-319.
- **DD — Sibling MCP distribution parity-sync + 5 native km_* tools + 2 new schemas + per-MC manifest** (edits `keeper-manifest-mcp-server/` sibling distribution; drops `apply_manifest`; closes AA gaps M-1 + M-3 + M-7). Evidence 320-339.
- **EE — pyproject `[mcp]` extra + LLM_SCAFFOLD pointer** (the ONLY pyproject delta from DSK). Fresh-venv install verify. Evidence 340-359.
- **FF — README polish + DEMO_SCRIPT + `docs/` 15-file triage** (Craig-grade first-look; per-file PORT/DROP/MERGE judgment). Evidence 360-379.

**WAVE 3 (after Wave 2 lands AND ZZ admins exist)**

- **GG — Live MCP smoke**: sibling MCP server pointed at one ZZ-bootstrapped MC's per-MC manifest (DD output). Exercise 8 ported tools (apply_manifest dropped) + 5 native km_* tools. Evidence 380-399.
- **HH — Governance verb live**: ZZ-bootstrapped admin creds (vault-read, never log). `propose_revoke` + `propose_offboard` + `propose_rotation` against real PAM records. Receipt sha256 stability check. Coordinate range with Sibling-D via status doc.

### Sibling-D wave plan

**Y₁ — close gap-A + gap-B (priority 1)**

- Schema: add `target_mc:` field to `keeper-ksm/keeper-ksm.v1.schema.json` (+ rich `ksm/ksm.v1.schema.json`).
- Pydantic model: `KeeperKsmManifestV1.target_mc: str | None`.
- Provider wire: route through `_with_mc_context` helper (the same one `keeper-enterprise.v1` uses).
- Token/OTAT live apply: wire `KsmToken` CREATE through `secrets-manager client add --app <uid> --name <name>` Commander verb. Stash OTAT URL in vault record per L063 redaction rules.
- Schema marker: `x-keeper-live-proof.status` bump after live evidence (paritied with tripwire test from Sibling-T).
- Evidence 400-429.

**Y₂ — gap-C msp-target-admin-bootstrap.v1 ergonomics**

- Add `admin: bool = true` row-level on `msp_target_admin_bootstrap`.
- When `admin: true`, inline the role-attach (collapses tier-04 + tier-05 into one CREATE for admin personas).
- When `admin: false`, just bootstraps the user with stashed password, no role.
- Backward-compat: existing manifests stay valid (default true matches today's behavior).
- Re-author X's tier-04 manifests post-merge to use the collapsed shape; verify idempotency.
- Evidence 430-449.

**Y₃ — gap-F + gap-D persona fidelity**

- New CLI verb: `keeper-manifest report external-roles --target-mc <id>` listing all roles visible in target MC scope (for manifests that need to reference external roles like "Privileged Manager" or "Compliance Officer"). Output: JSON list with `name`, `role_id`, suggested `uid_ref`.
- Schema: add `owner_user_uid_ref: str | None` to `KsmApp` (so per-persona KSM apps can be owned by their target user, not always the MSP admin).
- Provider wire: pass owner_user_uid through `secrets-manager app create` via Commander verb (may need new Commander verb or arg).
- Re-author X's tier-06 manifests with per-persona ownership. Tier-05 pam-operator/policy-enforcer get correct conceptual roles via gap-F output.
- Evidence 450-479.

**Live-apply tier-06 matrix (post-Y₁)**

- Once Y₁ lands and live-applies one persona end-to-end (e.g., acme-corp/corp-power-user), unfurl to all 10 personas.
- Requires ZZ admins to have landed (per-MC local-admin auth or shared MSP admin sequenced). Evidence 480-499.

### Sibling-T wave plan

**Investigation tracks (read-only, parallel-safe)**

- **L063-concurrency-detection** (W's open Q): Why didn't `_is_totp_rotation_error` fire under parallel TOTP collisions in W's pilot smoke? Hypothesis: the error message at concurrency may differ (e.g., a generic timeout instead of `two_factor_code_invalid` substring), or the exception type at parallel-context is different. Read W's evidence rows (100-119), reproduce locally with parallel stub, propose patch to `_is_totp_rotation_error` matching set or add concurrency-tolerant detection. Evidence 500-519. **Source patch GATED on parent.**
- **RPC-bypass teardown proper-fix** (Z's Option 1): Write a Python helper `demo/msp-lab/scripts/teardown_orphans_rpc.py` that bypasses `EnterpriseUserCommand` and calls `enterprise_user_delete` RPC directly with `enterprise_user_id` resolved from `enterprise-info -u --format json`. TDD-first with a stubbed RPC layer. Verify against the 5 ghost rows that ZZ will leave behind. Evidence 520-549. **Cleans up after ZZ.**
- **Tripwire parity tests**: Add `test_keeper_enterprise_v1_p0::test_keeper_enterprise_schema_loads` and `test_msp_target_admin_bootstrap_v1::test_schema_marker_status` modeled on Y's `test_msp_environment_p0::test_msp_schema_loads`. Lock current schema status literals. Evidence 550-569.
- **Audit followups** (from cross-family audit): 
  - CapabilityError truth table (which families raise which CapabilityErrors in which verbs).
  - Workspace/wheel schema parity (verify all schemas in source tree match shipped wheel).
  - `_MSP_COMMANDER_UNSUPPORTED_REASON` audit (cross-check reasons against capability matrix).
  - Evidence 570-589.
- **Scraper TLS fix**: Investigate the TLS errors blocking the public Keeper docs scraper. Likely a cert chain or SNI issue. Propose fix; do NOT run live scrape without parent gate (stale data already documented). Evidence 590-599.

**Lesson drafts (parallel-safe)**

Drafts only — parent codifies. Each lesson draft is a markdown file in `.internal/lessons-drafts-archive/L0NN-<slug>.md`:
- **L073** — Onion-layer halts: when a recovery dispatch reveals a deeper bug, set a max-onion-depth budget (3) and pivot strategy at depth-cap rather than going deeper.
- **L074** — Read-cross-scope ≠ write-owning-scope: Commander verbs may consult different views than they accept writes from; always identify the consulting view at design time.
- **L075** — Test assertions on doc-state literals: tests that lock schema/doc strings must be tripwires, not silent passthroughs; document the tripwire intent in a comment so future updates are deliberate.
- **L076** — Multi-flight commit-race staging hygiene: when N parallel subagents commit to the same branch, each must `git add` only its own files (not `git add -A`); document the hygiene in subagent dispatch prompts.
- **L077** — MCP-as-operator-interface pattern: MCP server as the operator-facing surface for keeper-manifest (vs CLI-as-only-interface); design implications for governance verbs.
- **L078** — Migration as source-tree-absorption pattern: DSK→keeper-manifest as a worked example of absorbing a prototype repo into a canonical one; what works, what doesn't.
- **L079** — Hack-vs-proper-fix choice criteria (re-email vs RPC-bypass): when to ship a 5-minute hack with a documented gap vs spend 1-2h on the proper fix.

---

## 6. Stop conditions (when sibling pauses and asks)

A sibling MUST pause and update status doc with `BLOCKED` if:
- Its work would touch a file outside its OWN scope.
- A subagent return reveals a design problem it cannot resolve within slot scope.
- It needs cross-sibling coordination (e.g., Sibling-M's MCP server depends on Sibling-D's schema change not yet landed).
- It hits a live-tenant error it cannot diagnose.
- It detects a daybook clobber risk (another sibling's section appears modified mid-commit).
- It runs out of evidence range (300-399, 400-499, 500-599 caps).
- It is uncertain whether a step requires operator decision.

A sibling MUST NOT auto-retry beyond the L073 onion-depth budget (max 3 retries on the same blocker).

---

## 7. Synchronization with in-flight work (as of 16:08 UK Thursday)

These subagents are in flight WHEN sibling boots; siblings must coordinate around them:

| Subagent | Owner | In-flight scope | Sibling impact |
|---|---|---|---|
| AA (b2e35352) | Parent | MCP demo climax design; live exercise of DSK MCP tools (read/propose only). Touching `docs/msp/mcp-demo-climax-design-*.md`, `.internal/evidence/msp-lab/fixtures-aa-150*`. Already landed commit `4f7a00a`. | **Sibling-M** must read AA's design doc when DD dispatch happens (port spec source). |
| BB (a6ec7d21) | Parent | DSK source inventory + migration map. Touching `docs/migration/dsk-to-keeper-manifest-2026-05-14.md` (NEW), `docs/migration/source-inventory-dsk-2026-05-14.md` (NEW), LLM_SCAFFOLD.md pointer. Single commit. | **Sibling-M** WAITS for BB return before dispatching CC/DD/EE/FF. BB output IS the dispatch input. |
| ZZ (bac36371) | Parent | G4 demo recovery via re-email. Touching `demo/msp-lab/manifests/01-/02-*`, evidence 200-252, two commits. | **All siblings** must NOT touch ZZ's scope. **Sibling-T** depends on ZZ landing before RPC-bypass teardown work begins (need ghost rows in the tenant to validate against). **Sibling-D** depends on ZZ for Wave 3 live-apply of tier-06. **Sibling-M** Wave 3 governance verb live depends on ZZ admins. |

---

## 8. Boot sequence (every sibling)

On first message:
1. Read this handoff doc end-to-end.
2. Read `.internal/orchestration/co-orchestrator-status.md` for current sibling states.
3. Read the parent's todo summary (will be relayed in the boot prompt; do NOT modify parent's todos).
4. Read your slot's wave plan above carefully.
5. Read the in-flight work table (§7) and identify what you must wait on.
6. Read recent commits: `git log --oneline -20`.
7. Read latest evidence INDEX: `.internal/evidence/msp-lab/INDEX.md`.
8. Write your `ALIVE` status doc entry with: (a) which wave you're starting, (b) which subagent you'll dispatch first, (c) ETA, (d) any blockers detected during boot.
9. Begin work.

---

## 9. Friday EOD deliverables (parent's checklist; siblings contribute to)

- [ ] DSK fully absorbed into keeper-manifest (Sibling-M Wave 2 + 3).
- [ ] New MCP server replaces DSK MCP in Cursor wiring (Sibling-M DD + GG).
- [ ] All 8 X gaps closed (Sibling-D Y₁/Y₂/Y₃).
- [ ] 10-persona dogfood matrix live-applied end-to-end (Sibling-D + Sibling-M).
- [ ] ZZ admins bootstrapped + idempotent (Parent ZZ).
- [ ] 7 lessons codified L073-L079 (Sibling-T drafts → Parent finalizes).
- [ ] RPC-bypass teardown lands (Sibling-T) — cleans up ZZ ghost rows.
- [ ] README + LLM_SCAFFOLD Craig-grade polish (Sibling-M FF).
- [ ] Final demo dry-run with operator (Parent).
- [ ] Force-push to `Keeper-Security/keeper-manifest` (OPERATOR-GATED).
- [ ] DSK repo deletion (OPERATOR — happens last).
