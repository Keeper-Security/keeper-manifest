# MCP demo climax — design + live-exercise dossier (2026-05-14)

> **NOTE (2026-05-14, 17:00 UK)**: This historical design doc is partially superseded by the customer-facing walkthrough [`docs/start/DEMO.md`](../../docs/start/DEMO.md) (hands-on Keeper engineer demo). Earlier presenter talk-track material was archived and removed from the repo. This doc retained for design-rationale context.

Authoring dispatch: **subagent AA** (parent: 2026-05-14 session).
Scope: survey + live-exercise the MCP layer of the dogfood stack; produce a
Friday-EOD demo-climax design backed by hard evidence.

Sibling docs:

- [`../AI_INTEGRATION.md`](../AI_INTEGRATION.md) — original MCP-server architectural pitch
- [`../NHI_GOVERNANCE.md`](../NHI_GOVERNANCE.md) — AI-agent / NHI identity declarative shape
- [`../../docs/start/DEMO.md`](../../docs/start/DEMO.md) — customer-facing demo walkthrough (the climax narrative once lived inside a separate presenter deck)
- [`dogfooding-test-matrix-design.md`](dogfooding-test-matrix-design.md) — X's per-MC persona matrix
- [`keeper-manifest-dogfood-gap-audit-2026-05-14.md`](keeper-manifest-dogfood-gap-audit-2026-05-14.md) — companion gap audit
- [`parallel-mc-provisioning.md`](parallel-mc-provisioning.md) — W's parallel-apply pattern

Evidence: rows **150-167** in `.internal/evidence/msp-lab/INDEX.md`.

---

## TL;DR

The MCP layer of the dogfood stack is **substantially built and live-exercisable today**. The 9-tool DSK MCP surface (which IS `keeper-manifest-mcp-server` shipping in-repo) returned green output for every tool against the lab fixture — including the refusal-pack path triggered with a deliberately-failing >3-principals fixture. The `mcp-secrets-binding.v1` manifest family is **partial** (typed-validation + offline diff + mock apply built; **JSON Schema file missing** from the packaged tree; no live provider). Friday demo is **GO** for the agent-driven governance climax; **NO-GO** for live `mcp-secrets-binding.v1` apply.

---

## Section A — Architecture diagram

```text
+---------------------------------------------------------------+
|                       Cursor agent                            |
|             (Claude Opus / GPT / any MCP host)                |
+---------------------------------+-----------------------------+
                                  |
              MCP protocol (stdio · JSON-RPC)
                                  |
                                  v
+-----------------------------------------------------------------------+
|                    DSK MCP server  (== keeper-manifest-mcp-server)    |
|                            read + propose; APPLY_BLOCKED=True         |
|                                                                       |
|    9 tools, all readOnlyHint=True / mutation:false / redaction on:    |
|    - dsk.list_records      (manifest read)                            |
|    - dsk.inspect_record    (manifest read; redactor strips secrets)   |
|    - dsk.list_principals   (manifest read)                            |
|    - dsk.blast_radius      (graph read; safety preflight)             |
|    - dsk.refusal_explain   (policy read; manifest-side refusal pack)  |
|    - dsk.policy_check      (policy read; aggregator)                  |
|    - dsk.propose_rotation  (proposal + SCITT-style unsigned receipt)  |
|    - dsk.propose_revoke    (proposal + receipt)                       |
|    - dsk.propose_offboard  (cascading proposal + receipt)             |
+-----------------+--------------------------------------+--------------+
                  |                                      |
       reads manifest YAML                  emits reviewable plan
   (KEEPER_MANIFEST_MCP_MANIFEST)               + unsigned receipt
                  |                                      |
                  v                                      v
+-----------------+------+      +---------------------+-+--------------+
|  per-MC YAML manifest  |      |     Human operator (HOTL gate)        |
|  (X's 04/05/06 trees   |      |  reviews plan + counter-signs receipt |
|   + W's 01/02 admin    |      |  before invoking the apply pipeline   |
|   tiers + AA fixtures) |      +-------------------+-------------------+
+------------------------+                          |
                                                    | counter-signed
                                                    v
                                +-------------------+-------------------+
                                |       keeper-manifest CLI             |
                                |  validate -> plan -> apply (Commander)|
                                |  52 manifest families                 |
                                |  --auto-approve only post-review      |
                                +-------------------+-------------------+
                                                    |
                            KSM-resolved MSP creds  | (with-msp-auth.sh + KsmLoginHelper)
                                                    v
+-----------------------------+ +-------------------+-------------------+
|  Per-user KSM apps          | |        Keeper enterprise (MSP)        |
|  (X's 06-mc-test-ksm-apps   | |   5 lab MCs: acme-corp, acme-pam,     |
|   tree — 5 MCs × 2 OTATs)   |--->  acme-policy, acme-msp-child,        |
|  Lab Master ADMIN KSM app:  | |   acme-agents                         |
|  gu9SvWBHRlPsmRhtjvRX9A     | |   N test users per MC                 |
+-----------------------------+ +---------------------------------------+
```

Every layer in this diagram is a Keeper-shop product:

| Layer                                  | Keeper product                                |
|----------------------------------------|-----------------------------------------------|
| MCP host (Cursor agent)                | (3rd-party; Cursor)                           |
| **DSK MCP server**                     | **keeper-manifest-mcp-server** (in-repo)      |
| **YAML manifest**                      | **keeper-manifest** (declarative source-of-truth) |
| **keeper-manifest CLI apply**          | **keeper-manifest** (51 families)             |
| **MSP creds resolution**               | **KSM** (per-user apps + Lab Master ADMIN)   |
| **Tenant + MCs**                       | **Keeper Enterprise / Commander API**         |
| **Auth boundary**                      | **KsmLoginHelper** (L063 TOTP auto-retry)     |

The only non-Keeper component is the MCP host. Everything else is a single-vendor stack — that is the **demo punchline**.

---

## Section B — Demo narrative (operator-facing, one paragraph)

> At Friday demo, the operator opens Cursor and types: *"Rotate every rotation-eligible secret in `acme-pam` and revoke `pam-rotator`'s grants on the production deploy token."*  The agent invokes `dsk.list_records scope="acme-pam"`  (read · redacted) to enumerate the records, calls `dsk.policy_check` to confirm the manifest is refusal-pack-clean, then for each candidate calls `dsk.blast_radius` to surface downstream principals before touching anything. Where the blast radius is clean, the agent calls `dsk.propose_rotation` (returns a YAML plan + an unsigned SCITT-style receipt sha256); for the principal revoke it calls `dsk.propose_revoke`. The MCP server's hard-wired `APPLY_BLOCKED=True` guarantees that no mutation has hit the tenant. The agent hands the operator a single reviewable plan bundle plus the receipts. The operator counter-signs in their terminal (`keeper-manifest apply <plan>` under `with-msp-auth.sh`), and watches the change land live in the Keeper Web Admin UI. Every credential involved — MSP-admin, KSM app tokens, OTATs — flowed through a per-user KSM app from X's dogfood test matrix; no master password ever left the operator's vault; every action is auditable from the receipt sha256 onward.

That is `Cursor → DSK MCP (governance) → keeper-manifest CLI (apply) → KSM-resolved creds → 5 MCs × N test users` in one continuous loop, with the human-in-the-loop sitting at exactly one well-defined boundary (counter-sign the receipt).

---

## Section C — Pre-Friday checklist

Status legend: ✓ = done · ▶ = in flight in another subagent · ✗ = blocker

| # | Item                                                                       | Owner / dispatch          | Status                                                                                       |
|---|----------------------------------------------------------------------------|---------------------------|----------------------------------------------------------------------------------------------|
| 1 | DSK MCP 9-tool live exercise green (incl. refusal trigger)                 | AA (this dispatch)        | **✓** Evidence rows 150-167; 9/9 green + 1 deliberate refusal triggered                      |
| 2 | DSK MCP server reachable from Cursor via standard config                   | (workspace config)        | **✓** `user-dsk-mcp` tools list non-empty; `CallMcpTool` exercises succeeded                 |
| 3 | 5 MCs provisioned in lab tenant                                            | C1 (landed)               | **✓** `00-msp-environment.yaml` applied 2026-05-14T10:13Z; 5×noop replan                     |
| 4 | 5 bootstrap admins live (post invite-accept OR via G4-retry-retry)         | Z (`teardown-orphan-invites.sh`) + operator | **▶ in flight** — G4-retry HALTED at MC-vs-MSP-parent scope mismatch (row 63); Z's structural fix pending |
| 5 | X's dogfood test-matrix manifests authored (`04/05/06`)                    | X                         | **▶ in flight** — manifests exist on disk per `git status`; evidence 120-149                 |
| 6 | KSM apply path live (post-Z + post-mc-admin-resolver)                      | X (post-Z)                | **▶ in flight** — gap-A (MC-scope envelope) + gap-B (OTAT live apply) per X's audit          |
| 7 | W's parallel-apply driver shippable for cohort plans                       | W                         | **▶ in flight** — `parallel-mc-apply.sh` at 100-109; `-j2` clean, `-j3+` hits TOTP ceiling   |
| 8 | Y's status-literal tripwires green                                         | Y                         | **▶ in flight** — `tests/test_msp_environment_p0.py` + others                                |
| 9 | Demo narrative + tool-call sequence written down                           | AA (this dispatch)        | **✓** Section B above                                                                        |
| 10 | `mcp-secrets-binding.v1` JSON schema published (for live validate path)   | (gap)                     | **✗ blocker — NO-GO for live `mcp-secrets-binding.v1` apply demo Friday**                    |
| 11 | `mcp-secrets-binding.v1` live provider (Commander mixin)                  | (gap)                     | **✗ deferred — Mock-only path is fine for the Friday narrative**                             |
| 12 | An MC-scoped manifest pointing the MCP server at lab tenant data          | (gap; trivial)            | **✗ deliverable — set `KEEPER_MANIFEST_MCP_MANIFEST` to one of X's 04-* manifests**          |

**Friday-EOD verdict**: **PARTIAL-GO**. The core climax (read+propose+receipt+counter-sign+apply) is fully demonstrable. The `mcp-secrets-binding.v1` family is mock-only, which is acceptable for narrative purposes (the demo shows the family validates + diffs + mock-applies, then says "live provider lands in 2-release cycle"). The dependency chain is items 4 → 5 → 6 (Z + X) for the per-MC personas; the AA-only path (with the bundled `sample.yaml`) is GO regardless.

---

## Section D — Gap audit for MCP layer

Eight gaps surfaced, ranked by demo-impact:

### Gap M-1 (CRITICAL for live-validate demo) — `mcp-secrets-binding.v1` JSON schema missing

**Observed**: `keeper_manifest.core.schema.SCHEMA_RESOURCE_BY_FAMILY['mcp-secrets-binding.v1']` resolves to `mcp-secrets-binding/mcp-secrets-binding.v1.schema.json`, but that file does **not** exist under `keeper_manifest/core/schemas/`. Empirically:

```python
>>> from keeper_manifest.core.schema import validate_manifest
>>> validate_manifest(yaml.safe_load(open('examples/mcp/acme-mcp-secrets.yaml')))
SchemaError: packaged schema not found for mcp-secrets-binding.v1
```

**But** typed validation via the Pydantic model works:

```python
>>> from keeper_manifest.core.models_mcp import McpSecretsBindingManifestV1
>>> McpSecretsBindingManifestV1.model_validate(doc)  # green; 3 servers
>>> compute_mcp_diff(m, live=None)  # 3 CREATE changes emitted
```

**Severity**: CRITICAL. **Difficulty**: LOW (one schema file to author + regression test).

**Proposed shape**: author `keeper_manifest/core/schemas/mcp-secrets-binding/mcp-secrets-binding.v1.schema.json` derived from the existing Pydantic model in `keeper_manifest/core/models_mcp.py` (the field surface is small: 9 fields across two nested objects). Cover with one `tests/test_mcp_secrets_binding.py` exercising `examples/mcp/acme-mcp-secrets.yaml`.

**Workaround for Friday**: pin the demo to typed-validation path (`McpSecretsBindingManifestV1.model_validate(...)`) rather than the JSON-Schema path.

### Gap M-2 (CRITICAL for live-apply demo) — no live provider for `mcp-secrets-binding.v1`

**Observed**: `keeper_manifest/providers/mock.py:1235` defines `apply_mcp_binding_plan` (offline stub). No corresponding `keeper_manifest/providers/_commander_mixins/` file. `mcp_diff.compute_mcp_diff` raises `NotImplementedError` when `live` is non-`None`.

**Severity**: CRITICAL for live-tenant readback; **HIGH** for the dogfood story.
**Difficulty**: HIGH. The "live" target for a `mcp-secrets-binding.v1` manifest is **the MCP config file on the operator's machine** (`~/.cursor/mcp.json`), not the Keeper tenant — so the provider is closer to a file-mutator + KSM-record-binder than a Commander mixin. There may not be a Commander API to call at all.

**Proposed shape**: a "vault-only" provider that:
1. Reads target MCP config file.
2. For each declared server×credential, resolves `uid_ref` → live KSM record + field name.
3. Generates a hardened MCP config (creds injected as env or file pointer, not literal value).
4. Returns a SCITT-style receipt.

This is a real product feature — track separately, not for Friday.

### Gap M-3 (HIGH) — `mcp-server-allowlist.v1` family same shape as M-1/M-2

**Observed**: `mcp-server-allowlist.v1` has model (`models_mcp_allowlist.py`), diff (`mcp_allowlist_diff.py`), and dispatch (`manifest.py`), but the schema directory `keeper_manifest/core/schemas/mcp-server-allowlist/` does not exist, and there's no live provider. Same status as `mcp-secrets-binding.v1`.

**Severity**: HIGH (paired with M-1 in the "MCP family" story). **Difficulty**: LOW for the schema, HIGH for the provider (it would gate operator-side MCP launches against an allowlist — a runtime, not a tenant, concern).

### Gap M-4 (MEDIUM) — DSK MCP refusal pack is one rule deep

**Observed**: `tools/refusal_explain.py::_fallback_validate` implements exactly one refusal: `REFUSE.SHARED_CREDENTIAL` (>3 principals). The mapping table (`_primitive`) references `REFUSE.WILDCARD_SCOPE` and `REFUSE.UNROTATED_AGE`, but those rules are **not** implemented. The header comment refers to a "refusal pack" implying a published bundle, but the bundle is just three string codes and one rule.

**Severity**: MEDIUM (the demo shows refusal at the manifest level; one rule is enough to **prove the concept**, but the operator narrative wants ≥3 rules to feel real). **Difficulty**: LOW (each new rule = one if-statement + one test).

**Proposed shape**: implement `REFUSE.WILDCARD_SCOPE` (no `scope: "*"` records) and `REFUSE.UNROTATED_AGE` (compare `last_rotated` + `rotation_settings.cadence_days` against now). Cover each with one failing-fixture + one passing-fixture test.

### Gap M-5 (MEDIUM) — DSK MCP doesn't speak keeper-manifest family format

**Observed**: The DSK MCP server's manifest reader (`mock_provider.py::load_manifest`) consumes a flat `records / principals / grants` shape (matching `sample.yaml`). The keeper-manifest CLI consumes `schema: <family>.v1` shaped manifests (pam-environment, keeper-enterprise, msp-environment, etc.). These are **two different YAML dialects**.

**Implication**: the demo cannot trivially "point the MCP server at acme-pam.yaml" — those files validate against `keeper-enterprise.v1`, not the MCP-server dialect.

**Severity**: MEDIUM (workaround: maintain a per-MC `dsk.yaml` translation layer; see Gap M-7). **Difficulty**: MEDIUM (either translate keeper-manifest manifests → MCP dialect, or teach the MCP server to read keeper-manifest dialect for the read-only tools).

**Proposed shape**: extend `mock_provider.load_manifest` with a `keeper-manifest.v1`-dialect adapter that maps `enterprise_users[]` → `principals[]`, `records[]` → `records[]`, `roles[]` + `nodes[]` → `principals[]`, and exposes the same `list_records`/`inspect_record`/`blast_radius` surface.

### Gap M-6 (LOW) — receipts are unsigned, no counter-sign tool

**Observed**: `receipt.py` builds `{sha256, timestamp, tool, inputs, signed_by_server: false}`. The README says "the human-gated `keeper-manifest apply` would later counter-sign the receipt", but `keeper-manifest apply` has **no `--counter-sign-receipt <path>` option**. The receipt is currently a stub-style audit anchor, not a SCITT statement.

**Severity**: LOW (the demo narrative still works — the operator sees the receipt and notes the sha256). **Difficulty**: MEDIUM (real SCITT integration is its own roadmap item; a thin sign-with-vault-record path is shippable in a week).

### Gap M-7 (LOW) — no per-MC MCP manifest in `demo/msp-lab/`

**Observed**: there is one example `examples/mcp/acme-mcp-secrets.yaml` (`mcp-secrets-binding.v1` family) and the bundled `keeper-manifest-mcp-server/keeper_manifest_mcp_server/sample.yaml` (MCP-dialect). The `demo/msp-lab/` tree has no per-MC MCP manifest — so the MCP server defaults to `sample.yaml` rather than to a per-MC view.

**Severity**: LOW (the demo can point `KEEPER_MANIFEST_MCP_MANIFEST` at a fixture; for Friday this is acceptable). **Difficulty**: TRIVIAL.

**Proposed shape**: `demo/msp-lab/manifests/07-mc-mcp-views/<mc-slug>.yaml` — one MCP-dialect manifest per MC, generated from X's 04/05/06 tree, listing X's test-user personas as `principals` and each MC's KSM apps as `records`.

### Gap M-8 (LOW) — no `keeper-manifest mcp` CLI subcommand

**Observed**: `keeper-manifest-mcp-server` is a separate package + console-script. There is no `keeper-manifest mcp-serve` subcommand on the main CLI. Documented in `docs/AI_INTEGRATION.md` as if it were one (`keeper-manifest mcp-server`), but the actual entry point is `keeper-manifest-mcp-server` (separate package).

**Severity**: LOW (cosmetic; aligns docs with reality). **Difficulty**: TRIVIAL (alias subcommand in `keeper_manifest/cli/main.py`).

---

## Section E — Recursive-flywheel recommendations

Three follow-up dispatches close the most demo-impactful gaps:

### Dispatch RF-MCP-1 — close Gap M-1 (LOW DIFFICULTY, CRITICAL IMPACT)

**Shape**: author `keeper_manifest/core/schemas/mcp-secrets-binding/mcp-secrets-binding.v1.schema.json` derived from the Pydantic model. Add `tests/test_mcp_secrets_binding.py` covering the existing `examples/mcp/acme-mcp-secrets.yaml`. Also add the matching schema for `mcp-server-allowlist.v1` (Gap M-3). Expected delta: 2 schema files (~250 lines each), 1 test file, ~3 hour single-subagent dispatch.

**Demo outcome**: `keeper-manifest validate examples/mcp/acme-mcp-secrets.yaml` returns `ok: schema-valid (mcp-secrets-binding.v1)` instead of `SchemaError: packaged schema not found`. This is the **single most important** Friday-grade improvement — it converts `mcp-secrets-binding.v1` from "partial" to "supported-offline".

### Dispatch RF-MCP-2 — close Gap M-4 + Gap M-7 (MEDIUM DIFFICULTY, MEDIUM IMPACT)

**Shape**: implement `REFUSE.WILDCARD_SCOPE` + `REFUSE.UNROTATED_AGE` (Gap M-4). Generate `demo/msp-lab/manifests/07-mc-mcp-views/<mc-slug>.yaml` from X's 04/05/06 trees (Gap M-7). Author a `with-mcp-view.sh` helper script that sets `KEEPER_MANIFEST_MCP_MANIFEST=<slug>.yaml` and launches the MCP server. Cover with three failing-fixture + three passing-fixture tests in `keeper-manifest-mcp-server/tests/`.

**Demo outcome**: the MCP server can be pointed at a real lab MC's view (e.g. `acme-pam`'s test users) and produces a non-trivial 3-rule refusal pack output. The demo narrative becomes: "agent asks for rotation in acme-pam → policy_check fires → the unrotated-90-day rule flags 2 records → agent proposes rotation → operator counter-signs".

### Dispatch RF-MCP-3 — close Gap M-2 partial (HIGH DIFFICULTY, HIGH IMPACT) OR Gap M-6 (MEDIUM DIFFICULTY, LOW IMPACT)

Two viable angles depending on parent priority:

**RF-MCP-3a** (closer to "real product"): build the vault-only live provider for `mcp-secrets-binding.v1` (Gap M-2). Scope: a `keeper_manifest/providers/_mcp_secrets_binding/` package that mutates the operator's `~/.cursor/mcp.json` in-place, with KSM uid_ref resolution. ~2 weeks of dispatched work; ships behind `KEEPER_MANIFEST_PREVIEW=mcp_secrets_binding`.

**RF-MCP-3b** (cheaper, narrative win): build a `keeper-manifest counter-sign-receipt <path>` CLI subcommand that wraps the receipt in a vault-record with operator-signed proof (Gap M-6). Wires the SCITT-statement-shaped receipt through to a Keeper vault record (gives the receipt an auditable home). ~3 days dispatched.

Recommendation: **RF-MCP-3b first** (closes the narrative loop end-to-end); **RF-MCP-3a** after Friday demo as a roadmap item.

---

## Evidence index for this dispatch

| Row | Tool / file                                                | Status                |
|-----|-----------------------------------------------------------|-----------------------|
| 150 | `dsk.list_records` output (JSON)                          | green                 |
| 151 | `dsk.list_records` interpretation (MD)                    | —                     |
| 152 | `dsk.list_principals` output (JSON)                       | green                 |
| 153 | `dsk.list_principals` interpretation (MD)                 | —                     |
| 154 | `dsk.inspect_record` output (JSON)                        | green                 |
| 155 | `dsk.inspect_record` interpretation (MD)                  | —                     |
| 156 | `dsk.blast_radius` output (JSON)                          | green                 |
| 157 | `dsk.blast_radius` interpretation (MD)                    | —                     |
| 158 | `dsk.propose_rotation` output (JSON)                      | green (receipt sha256 8cee296d…) |
| 159 | `dsk.propose_rotation` interpretation (MD)                | —                     |
| 160 | `dsk.propose_revoke` output (JSON)                        | green (receipt a97c5da1…)         |
| 161 | `dsk.propose_revoke` interpretation (MD)                  | —                     |
| 162 | `dsk.propose_offboard` output (JSON)                      | green (receipt 2799c849…)         |
| 163 | `dsk.propose_offboard` interpretation (MD)                | —                     |
| 164 | `dsk.refusal_explain` output (JSON) — refusal + ok paths  | green (both paths)    |
| 165 | `dsk.refusal_explain` interpretation (MD)                 | —                     |
| 166 | `dsk.policy_check` output (JSON) — refusal + ok paths     | green (both paths)    |
| 167 | `dsk.policy_check` interpretation (MD)                    | —                     |

Plus the refusal-trigger fixture: `.internal/evidence/msp-lab/fixtures-aa-150/over-shared-credential.yaml` (deliberately fails `REFUSE.SHARED_CREDENTIAL`).

---

## Surprises (for the report-back)

1. **DSK MCP IS keeper-manifest-mcp-server.** The 9-tool DSK server configured in the workspace (`~/.cursor/projects/empty-window/mcps/user-dsk-mcp/`) is the in-repo `keeper-manifest-mcp-server` package, configured with `dsk.<verb>` tool names instead of `keeper-manifest.<verb>`. The descriptor JSON files at `/Users/martin/.cursor/projects/empty-window/mcps/user-dsk-mcp/tools/` are simplified mirrors of `TOOL_SPECS` in `keeper_manifest_mcp_server/server.py`. This is **not** a separate server; the dogfood story is therefore tighter than the dispatch brief implied — Keeper ships its own MCP server as part of keeper-manifest.

2. **Public Keeper MCP exists separately.** Web search surfaced `keepersecurity.com/integrations/model-context-protocol-mcp/` and `github.com/Keeper-Security/keeper-mcp-node` (Docker + Node implementations). This is a **vault-access MCP** (list/search/retrieve/create/update/delete secrets), **complementary** to the in-repo governance MCP. The demo can mention both: "Keeper ships two MCPs — `keeper-mcp-node` (vault access for AI agents) and `keeper-manifest-mcp-server` (declarative governance for AI agents). No PAM vendor ships either."

3. **No tenant credential context needed.** Every DSK tool operates on the **manifest YAML file** pointed to by `KEEPER_MANIFEST_MCP_MANIFEST` — none of them call the live Keeper tenant. The "live exercise" surfaces redaction + plan-shape + receipt anchoring, not tenant readback. This is by design (the boundary is exactly at the proposal / apply seam) but it does mean the dispatch's framing of "exercise against the lab tenant" maps to "exercise against a lab-shaped fixture", which is what was done.

4. **`mcp-secrets-binding.v1` is viable mock-only today.** Typed validation + offline diff + mock-apply all work green. The missing JSON Schema file (Gap M-1) is the only blocker on the JSON-Schema validate path. Fixing it is a half-day dispatch.

5. **Concurrent commit observed mid-dispatch.** Pre-dispatch: HEAD at `fa641f7` (Z's structural patch). No new commits observed during AA's read+write phase; W's parallel-mc-apply.sh + 04/05/06 manifests are still untracked per `git status` (X's authoring still in flight).
