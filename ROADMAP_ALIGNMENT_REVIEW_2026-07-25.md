# Keeper Manifest — Full Review & Roadmap Alignment Update

Date: 2026-07-25. Supersedes/extends `ROADMAP_ALIGNMENT_REVIEW.md` (2026-07-07).
Inputs: full staging repo (core + webui), Keeper Jira/Confluence (live queries 2026-07-25), Keeper-Security GitHub org + PyPI, Commander release history.

---

## 0. Executive summary

1. **ERRATA (2026-07-25 recheck):** Commander **`v18.0.13` is public** — GitHub Latest tag, PyPI latest, and `.commander-pin` `040221b0` all match. The earlier claim that 18.0.13 was not installable is **false** as of this recheck. **Do not** dual-track-downgrade to 18.0.8. Remaining pin work is doc hygiene + tracking `upstream/release` (8 commits ahead of the tag; see `docs/capabilities/COMMANDER_RELEASE_BRANCH_DELTA.md`). *(Original §1 text below retained for audit history; treat this errata as authoritative.)*

1b. **~~The Commander pin `==18.0.13` is not publicly installable.~~** ~~GitHub's latest Commander release is v18.0.10…~~ **Superseded by errata above.**
2. **The July 7 review's top action items are all still open** — none of the nine §5 recommendations landed in code (details §4).
3. **The Terraform-provider overlap risk has materialized.** `terraform-provider-commander` (Service Mode, tenant/vault management) is public and actively shipping: v1.0.0 Mar 27 → v1.2.0 Jul 16, now with `commander_secrets_manager` and NSF folder resources. The "manifest as the engine" decision was never forced and upstream built the competing surface. Positioning must now be reactive, not preventive.
4. **NSF (Nested Shared Folders) is the dominant Commander workstream right now** — 25+ KC tickets landed or in flight since July 7 (pam config/rotation/launch/KSM/rbi/connection NSF support, tree JSON permissions, import-to-NSF). `sharing_diff.py` was moved but not refactored (now 1,357 lines) and has no NSF fixtures. The window to do MNT-302/MNT-308 "before NSF churn arrives" is closing — NSF churn is arriving.
5. **WebUI is in strong shape overall** (FastAPI thin wrapper, 204 tests, deliberate security posture) with one real gap: **`POST /api/migrate/apply` defaults to a live apply** (`dry_run=False`, no "I understand" ack), inconsistent with every other mutating route. One-line-ish fix, should ship first.
6. Keeper's AI/MCP roadmap accelerated: AI-388 (Desktop MCP) and AI-390 (Property File) are both **In Review**; the "MCP and AI Governance in the Vault" FEAT spec (Craig/Chitro, Jun 2026) defines role-policy AI Agent Access, ARAM MCP event telemetry, and an AI Governance console. Manifest's `mcp-server-allowlist.v1`, `ai-agent.v1`, and MCP-server telemetry should be designed against this spec — it now exists, where in July it was only an epic.

---

## 1. Upstream reality check (Commander / PyPI / GitHub)

| Claim in repo | Reality (2026-07-25) | Impact |
|---|---|---|
| `keepercommander==18.0.13` (pyproject.toml:46, deploy/requirements-pinned.txt:42, deploy/README.md) | No 18.0.13 on GitHub releases (max v18.0.10, Jul 2) or PyPI (max 18.0.8, Jun 13) | Fresh installs break; CI on public index breaks; external evaluators blocked |
| `docs/capabilities/COMMANDER_18.0.13_DELTA.md` — probes detect `pam cnapp`, native `secrets-manager usage --format json` | KC-1290 (pam cnapp) is in **QA**, not in any tagged release; KC-1364 "Cnapp v4" In Progress | Delta doc describes a pre-release internal build; label it as such |
| Live smoke baseline: Commander **18.0.11** (2026-07-08 lab) | 18.0.11 also has no public tag | The whole 18.0.11–18.0.13 capability story rests on internal builds |
| Setup guide says 18.0.7, COMPATIBILITY_ACTION_PLAN says pin is 18.0.9 → bump to 18.0.10 | Mutually inconsistent | Doc pass needed |

**Recommended fix:** dual-track pinning. Public/default: `keepercommander==18.0.8` (last pip-installable) with capability gating degrading gracefully; internal/lab: the git-SHA pin, clearly labeled. Document the split in COMPATIBILITY.md and deploy/README.md. Also worth asking the Commander team why 18.0.9+ stopped going to PyPI — if publishing resumes, this problem shrinks.

**Also new upstream, relevant to architecture:**
- **`keepersdk` (Commander SDK for Python)** 1.0.0 → **1.2.3 (Jul 23, 2026)** on PyPI; 1.2.x covers NSF, one-time shares, PAM discovery/tunnels, MSP ops, KSM app config. This is a credible long-term replacement for the subprocess/argv Commander provider — same hedge the July review assigned to the future "Admin API," but installable today. Worth a prototype spike (`sdk` provider) alongside the existing transports.
- Behavioral changes inside 18.0.x a wrapper must absorb: config.json relocated to OS user-data dir (18.0.4), `kd-*`→`nsf-*` rename (18.0.3), `get` output masking of secret fields (18.0.8), service-mode cross-API-key GET restriction + command-injection block (18.0.4), DAG transport change (18.0.8). Verify probe coverage for each.

## 2. Jira status changes since July 7 (verified live)

| Ticket | July 7 status | Now | Manifest consequence |
|---|---|---|---|
| [KC-1342](https://keeper.atlassian.net/browse/KC-1342) Quartz CRON seconds-drop | Backlog | **Done** (Jul 6) | COMPATIBILITY_ACTION_PLAN still lists it as Backlog — update; decide when to retire the CMP-103 cron normalization workaround (keep until the fix ships in a *public* release) |
| [KC-1290](https://keeper.atlassian.net/browse/KC-1290) pam cnapp | In Progress | **QA** (Jul 10); successor **KC-1364 "Cnapp v4"** In Progress | `cnapp.v1` family design can start against the (now detailed) command tree; ship gate remains "tagged public release" |
| [PG-249](https://keeper.atlassian.net/browse/PG-249) Gateway scaling instances | Blocking gateway scaling UI | **Closed** (Jul 14) | The blocker on gateway scaling is gone — schedule `gateway-ha.v1` preview→live evaluation (max_instances already wired) |
| [AI-390](https://keeper.atlassian.net/browse/AI-390) Property File record type | "Dev Complete" | **In Review** (Jul 22) | Still not in `keeper-vault.v1` (zero matches in schemas). Caveat: Property File appears in no public KSM SDK/CLI release note yet — it's a Desktop-App-first feature (virtual mount + approval UX per FEAT spec), so model the *record type* now, not the mount semantics |
| [AI-388](https://keeper.atlassian.net/browse/AI-388) Keeper Desktop MCP | Doing | **In Review** (Jul 23); E2E via-desktop shell entry proven; siblings AI-378/AI-402/AI-517/AI-518 | The "two Keeper MCPs" positioning statement is now urgent (see §5) |
| SYS-3461 Auto-apply Terraform | — | Blocked – In Progress | Dogfooding pitch still viable but DevOps is blocked on their own item |
| SYS-3632 Project Dogfood | — | Triage (epic: standalone internal Keeper deployment) | Bigger scope than assumed — manifest fits as the tenant-config layer of that project |
| DR-1109 IPv6 rotation | — | Research (stale since Oct 2025) | No change |

Note: the July 7 review cited **SYS-5003** for dogfooding — that ticket is actually "Add new Domain to Checkout CSP for Rakuten APAC" (unrelated). Citation error in the prior review; the dogfooding epic is SYS-3632.

## 3. The NSF wave (new since July 7 — highest-volume signal in KC)

Commander is mid-flight on a coordinated NSF support push. Landed (Done/Closed): NSF for pam workflow (KC-1287), pam config new/edit/list/remove (KC-1275/1276/1285), pam rotation edit/list/info + scripts (KC-1283/1284), KSM subcommands (KC-1358), share-attempt owner handling (KC-1361), folder-owner in classic get JSON (KC-1343), team-name accessor fix (KC-1354), sub-folder team permission removal (KC-1339). In QA/Documenting: **tree `--format json` with user/team permissions for classic + NSF without N× get calls (KC-1370/KC-1371)**, pam project export/import/extend (KC-1286/1272/1273), credential-provision + pam access user provision (KC-1278/1279), `--rotate-on-expiration` for nsf-share-record/folder (KC-1302/1303), pam action rotate (KC-1366). In Progress: pam launch (KC-1282), pam connection edit (KC-1359), pam rbi edit (KC-1360), pam action saas (KC-1369), CyberArk NSF import (KC-1355), share-expiration bug (KC-1362). Backlog: classic→NSF import (KC-1340), generic import (KC-1357), NSF listing from service accounts (KC-1375).

**Manifest actions:**
1. **Do the sharing-domain refactor now.** `sharing_diff.py` is 1,357 lines (it *grew* since July; the move to `core/domains/vault/` was cosmetic) and `ksm.py` is unchanged at 2,264 lines. MNT-302/MNT-308 remain pending in REMEDIATION_PLAN Phase 5. NSF semantics will change what sharing diffs against — this was a "before NSF arrives" task and NSF is arriving.
2. **KC-1370/1371 are a direct win**: manifest's sharing/permission discovery can drop N× `get`/`nsf-get` calls once tree JSON carries permissions. Add a probe + fast path when it ships publicly.
3. Add NSF fixtures to sharing tests ahead of schema work; track KC-1361/1362 semantics (owner-share rejection, expiration enforcement) since diffs may currently propose shares Commander will start rejecting.
4. Watch KC-1372 (enterprise-info returning IDs, Documenting) — removes name-matching fragility in the enterprise handler.

Other Commander motion worth tracking: KC-1353 PAM recording list/download commands (In Progress — future ops/report surface), KC-1373 PAM Profiles (Backlog — will need schema support once real), KC-1368 Google Chat approvals + KC-1327 multi-channel Slack approvers (Done — re-test the "Slack approval receipt lifecycle" STILL_BLOCKED row in UPSTREAM_BLOCKERS.md), KC-1363/KC-1210/KC-1212 service-mode throttling/sync fixes (Done/Closed — relevant to the `service` provider and the HA ask).

## 4. July 7 action-item scorecard (§5 of prior review)

| # | Action | Status |
|---|---|---|
| 1 | Terraform provider alignment decision with Craig/Metron | **Not done — overtaken by events.** `terraform-provider-commander` shipped v1.1.0 (May 7) and v1.2.0 (Jul 16) publicly. Reframe: interop instead of prevention — e.g. manifest imports/exports provider-managed resources, shares family schemas, or provider delegates complex diffs. Still needs the conversation, but the ask changed. |
| 2 | MCP positioning + ARAM event alignment | **Not done — now more urgent.** AI-388 In Review, plus Keeper now has *public* KSM MCP servers (keeper-mcp-node, keeper-mcp-golang-docker) and the marketed "Agent Kit". That's at least four "Keeper + MCP" stories in the wild; manifest's read/plan-only MCP needs its one-pager. FEAT spec "MCP and AI Governance in the Vault" defines the ARAM telemetry contract (tool, session ID, agent, acting user, client app) — align manifest MCP telemetry to it. |
| 3 | Manifest requirements into Advanced Workflow spec | Not verifiable from repo; `jit-access.v1` still Preview, `cloud-jit.v1` still Roadmap. Keep pushing — VAUL-9078 (folder-level JIT workflow gating) shows the concept moving vault-side. |
| 4 | Property File in `keeper-vault.v1` | **Not done.** Zero schema references. AI-390 In Review upstream. |
| 5 | Pitch `migrate scan` to Chitro (NHI free tool) | Not verifiable from repo; NHI Discovery V1 unchanged in what we could see. Note Chitro is PM on the MCP/AI Governance spec — same conversation, two agenda items. |
| 6 | Refactor sharing_diff.py + ksm.py | **Not done** (1,357 / 2,264 lines; Phase-5 tasks still pending). |
| 7 | Dogfooding proposal to DevOps | Open; SYS-3632 is in Triage as a full internal-deployment epic — good timing to attach manifest to its plan. (Prior review's SYS-5003 cite was wrong.) |
| 8 | Stakeholder seat in HA Service Mode design | Not verifiable from repo. Service-mode fixes (KC-1210/1212/1363) suggest active work — re-raise. |
| 9 | Propose `certificate-lifecycle.v1` | **Not done** (name appears only in the old review). |

July's engineering effort went instead to: Commander "18.0.13" gap wiring, three new families (`keeper-secrets-sync.v1`, `keeper-manifest-apply-envelope.v1`, `keeper-email.v1` — 58 total), EPM promotion to Supported (18.0.11 lab, live-proven), USS discovery fixes, and the WebUI P2 pack. Real work — but the alignment backlog didn't move, and item 1's window closed.

## 5. WebUI review (first full pass — not covered on July 7)

**Architecture (sound):** FastAPI thin wrapper shelling to `keeper-manifest --json` (opt-in in-process CliRunner via `KEEPER_MANIFEST_WEBUI_INPROCESS=1`; streaming always subprocess). Framework-less SPA, no build step. SSE streaming with concurrency caps, run-dedup, redacted 0600 history files. Optional shared bearer token; loopback-only default with host-header allow-list, CSRF/origin checks, CSP headers, per-IP rate limiting, per-run stream tokens. 204 tests incl. mocked + real-CLI integration tiers. Views: Dashboard, Validate/Plan/Diff (field-level drill-down), Apply/Import (gated), Manifests editor, Graph/Blast/Ops/Coverage/History, Migrate, constrained interactive CLI, optional AI assistant (read-only tools, hard-bounded system prompt).

**Findings, in priority order:**

1. **`POST /api/migrate/apply` performs a live apply by default.** `MigrateApplyRequest.dry_run` defaults to `False` (models.py:79) and there is no ack gate — while `/api/apply` and `/api/import` require `dry_run=false` **plus** the literal ack `"I understand"`, and `/api/adopt` is hard-forced to dry-run. A default-body POST mutates real files/vault state. Fix: default `dry_run=True` and require the same ack for `--no-dry-run`. *(Verified in code.)*
2. **Basic-auth-password-as-bearer** (`server.py` `_has_valid_bearer`): the master token is accepted as an HTTP Basic password (for Keeper PAM RBI autofill). Intentional and constant-time, but widens the auth surface — document it in the security posture table and consider a dedicated `KEEPER_MANIFEST_WEBUI_RBI_PASSWORD` instead of reusing the master token.
3. **`KEEPER_MANIFEST_WEBUI_ENABLE_WRITES=1` allows unauthenticated manifest writes** on loopback (PUT /api/manifest without a token). Fine for solo-dev; footgun on shared hosts. Require token+writes together, or at least log loudly.
4. **Docs drift (three concrete stale spots):** WEBUI_CLI_INTEGRATION.md lists `export`/`discover`/`scan` as "deliberately not wired" but all three have routes; it describes `_consteq` as char-by-char XOR but code uses `hmac.compare_digest`; README simultaneously claims the editor does and doesn't save to disk. Also narrative versions "v0.2.1/v0.2.2" vs. package `0.1.0`.
5. **Unwired API-only surfaces:** `/api/families`, `/api/capability-matrix`, `/api/orient`, migrate apply/inject-sdk/bridge exist server-side but aren't in the SPA — either wire them or mark them experimental in OpenAPI.
6. **Coverage gaps to plan (not bugs):** no drift-watch integration (sibling package entirely absent from webui — natural "Drift" tab candidate and the strongest dogfooding demo), no compliance-bundle view (CLI-only), no MSP/managed-company selector (only `target_mc` pass-through), no multi-user auth story (fine for the current single-operator posture; blocks any hosted/team deployment).
7. **Roadmap alignment note:** the webui's AI assistant (read-only MCP tools, approval-gated posture) is philosophically aligned with the FEAT "MCP and AI Governance" spec — worth citing that spec in DESIGNER_PACK and emitting assistant/tool-call events in the ARAM-compatible shape when telemetry lands.

## 6. Repo hygiene (cross-cutting)

- `COMPATIBILITY.md` claims "SDK version covered: v2.0.0" in three places; the package is 0.1.0 everywhere else. Stale — fix before anyone external reads it.
- All July work sits in `[Unreleased]`; the only tag is 0.1.0 (Jun 3). Cut a release so the 18.0.x wiring, 58-family count, and EPM promotion map to a version.
- `.commander-pin` (git SHA) vs `pyproject.toml` (version string) express the pin two different ways — document which wins (see §1 fix).
- Live smoke baseline (18.0.11 lab) ≠ pin (18.0.13): label 18.0.13 as "offline-probe-audited, not live-smoked."
- KC-1342 status in COMPATIBILITY_ACTION_PLAN.md ("Backlog") is stale — it's Done.

## 7. Recommended actions (priority order) — scorecard 2026-07-25 implement

| # | Action | Status |
|---|---|---|
| 1 | Pin / compat truth (not downgrade to 18.0.8) | **DONE** — PyPI+tag 18.0.13; `ALIGNMENT_REGISTRY` dual-track vs `upstream/release` |
| 2 | WebUI migrate/apply dry-run + ack | **DONE** |
| 3 | Sharing/NSF slice + MNT-302/308 P1 | **PARTIAL** — KC-1361 CONFLICT, helpers extract, NSF fixtures; full ksm.py split Phase B |
| 4 | MCP positioning + FEAT cites | **DONE** — `MCP_POSITIONING.md`, DESIGNER_PACK + pitch cite |
| 5 | Terraform interop doc | **DONE** — `TERRAFORM_INTEROP.md` (stakeholder ACK still open) |
| 6 | Property File in vault schema | **DONE** — `propertyFile` (+ `file`) type; schema test |
| 7 | keepersdk spike | **DONE** — design doc + stub provider (no cutover) |
| 8 | gateway-ha eval note | **DONE** — CAPABILITY_STATUS note |
| 9 | Slack STILL_BLOCKED reconfirm | **DONE** — receipt lifecycle still blocked |
| 10 | SYS-3632 dogfood cite | **DONE** — registry + pitch path; DevOps attach human |
| 11 | Housekeeping (v2.0.0, webui docs, dogfood runner) | **DONE** — tag cut deferred (no push/tag unless asked) |
| — | Release-branch wire (tree JSON probe, service 429) | **DONE** (probe gated; enable on tip/tag) |

See also [`docs/capabilities/COMMANDER_RELEASE_BRANCH_DELTA.md`](docs/capabilities/COMMANDER_RELEASE_BRANCH_DELTA.md).

## 8. Confidence & verification notes

Verified directly (high confidence, ~95%+): all repo facts (pins, file sizes, route behavior, missing Property File, migrate-apply defaults — checked in source); Jira statuses (queried live 2026-07-25).
Externally sourced via research agent (medium-high, ~85%): GitHub/PyPI release ladder, terraform-provider-commander releases, KSM SDK versions. The July 7 review said "PyPI 18.0.10" where we now find PyPI stops at 18.0.8 — one of the two snapshots is wrong; **re-verify `pip index versions keepercommander` from a machine with PyPI access before acting on §7.1**, since it's the highest-impact claim.
Not verifiable from available sources: whether actions 3/5/8 from July 7 happened in conversations outside the repo/Jira.

## 9. Sources

- Jira (live 2026-07-25): AI-388, AI-390, KC-1230, KC-1290, KC-1342, KC-1364, PG-249, SYS-3461, SYS-3632, DR-1109, and KC project updates ≥2026-07-07 (NSF series KC-1272…KC-1375)
- Confluence: [MCP and AI Governance in the Vault](https://keeper.atlassian.net/wiki/spaces/FEAT/pages/5000888541) (FEAT, Craig Lurey/Chitro Neogy, modified Jun 3 2026)
- GitHub/PyPI: Keeper-Security/Commander releases, keepercommander PyPI history, terraform-provider-commander, terraform-provider-secretsmanager, secrets-manager SDK releases, keepersdk PyPI, keeper-mcp-node, keeper-mcp-golang-docker
- Repo: CHANGELOG.md, docs/capabilities/* (incl. COMMANDER_18.0.13_DELTA.md, CAPABILITY_STATUS.md, UPSTREAM_BLOCKERS.md), COMPATIBILITY_ACTION_PLAN.md, REMEDIATION_PLAN.md, keeper-manifest-webui/* (server.py, routers/*, models.py, README, WEBUI_CLI_INTEGRATION.md), ROADMAP_ALIGNMENT_REVIEW.md (2026-07-07)

## Dogfood 2026-07-25

- Offline/local gates green after smoke harness `58efd16`/`25715d1` (Commander 18 share-folder `-r`, vault `generate: true`).
- Harness: `scripts/dogfood/run_dogfood.sh` (plan exit 2 + conflict=0 = PASS; offline PAM SKIP).
- Live scenario reds after parallel runs were mostly orphan unmarked vault rows + API throttle — not pin misalignment.
- MSP `plan` with updates pending (exit 2, conflict 0) is healthy, not a product failure.
