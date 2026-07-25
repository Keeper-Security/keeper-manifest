# Keeper Manifest × Commander × Company Roadmap — Alignment Review

Date: 2026-07-07. Inputs: keeper-manifest staging repo (code + capability docs), Commander upstream state (PyPI 18.0.10, release branch), Keeper Jira/Confluence (KC-1230, KC-1290, KC-1342, AI-388, NHI report, Commander Offline Mode), and the Top Initiatives document (July 5, 2026).

---

## 1. Roadmap items keeper-manifest already delivers (underexposed wins)

| Roadmap item | Owner | What manifest has today |
|---|---|---|
| NHI Discovery V1 — "Free basic tool for local", secrets in containers/CI-CD | Chitro | `keeper-manifest migrate scan` already scans codebases, env files, and compose files for hardcoded secrets and onboards them to KSM (see `demo/showcase/migrate-demo`). This is the seed of the free-to-pay Secrets Scanner funnel — currently unconnected to the initiative. |
| Metron: "Indirect REST API using Commander Service Mode" | Metron | The `service` provider is exactly this pattern, shipping today (`CommanderServiceProvider`, `KEEPER_SERVICE_MODE=1`). |
| DevOps: Dogfooding KeeperPAM (SYS-3632), Auto-apply Terraform (SYS-3461), Configuration Management | Tom S. | Manifest's GitOps loop (validate/plan/apply + `ci-check` + drift-watch + stable exit codes) is purpose-built for declarative tenant configuration — a natural dogfooding candidate alongside PAM itself. |
| Compliance V2 evidence needs | Eva | Manifest ships compliance bundles, audit/verify, and signed-output support (minisign) under Ongoing Operations. |
| Commander backlog: enforcement templates, MSP role templates for MCs | — | `msp-environment.v1`, `keeper-policy.v1`, `msp-target-admin-bootstrap.v1` are live families that model these as code today. |

**Action:** these are cheap wins for visibility — one internal note to the initiative owners mapping manifest capability to their line item.

## 2. Overlaps requiring an explicit alignment decision

### 2.1 New Terraform provider (Metron) vs. keeper-manifest
Metron's list has "All new Terraform provider based on Service Mode for Tenant and Vault management." Keeper-manifest already implements declarative tenant management (diff engine, ownership markers, 50+ families) and ships a Terraform module wrapping `apply`. Building a second declarative engine inside a TF provider duplicates the hardest parts (diff semantics, capability gating, redaction) and guarantees divergence.
**Recommendation:** the new TF provider should delegate to the keeper-manifest library/CLI (plan/apply as the engine, provider as the interface), or at minimum share the family schemas. Needs a decision with Craig/Metron before the provider work starts.

### 2.2 Desktop MCP (AI-388) vs. keeper-manifest MCP server
AI-388 is a *user-scoped, write-capable* vault MCP inside the Desktop App ("whatever a user can do in the vault, the MCP should be able to do", popup authZ, ARAM telemetry, PAM session control via desktop bridge). Manifest's MCP is *tenant-config-scoped, read/plan-only* with apply structurally absent. These are complementary, not duplicative — but externally they'll both be "Keeper's MCP server."
**Recommendations:**
- Publish a one-page positioning statement (interactive vault agent vs. infrastructure-as-code proposer) before both are public.
- Align manifest MCP telemetry with the ARAM V2 "MCP/agent event types" (Eva's initiative) and AI-388's telemetry contract (client app, session id, tool name, acting user) so all MCP activity lands in ARAM uniformly.
- The coming-soon family `mcp-server-allowlist.v1` should be designed against AI-388's tool catalog and EPM's Agentic-AI AllowExecutionList — three teams are building allowlist concepts for AI tooling right now.

### 2.3 NHI Secrets Scanner vs. `migrate scan`
See §1. Risk is a parallel scanner being built from scratch under NHI Discovery V1 while `migrate scan` already covers "secrets in containers / CI-CD / codebases" for the local case. Decide: extend `migrate scan` (fastest to the free-tier tool) or fold its detection rules into the new scanner.

### 2.4 HA Service Mode (Presidio ask, Craig, ⬛)
Manifest's service provider currently documents "one API key against one session; not a multi-tenant control plane." HA service mode changes those assumptions (multiple endpoints, failover, session distribution). Manifest should be named a stakeholder in the HA design so the provider gets health-check/failover semantics rather than retrofitting.

## 3. Roadmap dependencies that unlock current manifest gaps

| Roadmap item | Manifest gap it unlocks | Manifest action when it ships |
|---|---|---|
| **Advanced Workflow** — JIT approval on PAM User records, sequential multi-level approvals (Ron, ⬛🎨) | #1 upstream gap: standalone JIT policy lifecycle (no Commander writer/readback today) | Move `jit-access.v1` preview → live. **Act now:** get manifest requirements into the Advanced Workflow spec — a Commander writer *and* JSON readback contract, to avoid a repeat of the `pam rotation info` JSON gap (KC-1230 took a release cycle to close). |
| **Admin API / Direct REST API** (Integrations backlog: lock/unlock user, team/role ops, invite, rotate, discover) | Subprocess fragility of the Commander provider; argv drift risk on every Commander release | Prototype an `admin-api` provider once endpoints stabilize; long-term this replaces the most brittle transport layer in the codebase. |
| **KSM Application Sharing V2** — multi-app per gateway, admin-rights sharing, client revocation, editable IP allowlist (Neeraj, ⬛) | Manifest's KSM gap rows (client revocation, app metadata update have no stable Commander surface) | `keeper-ksm.v1` schema + handler churn; `ksm.py` is already the largest file (2,264 lines) — do the MNT-302 split *before* V2 lands. |
| **New record types** — API Key, Crypto, Certificate (Derek, ⬛); **Property File** (AI-390, *Dev Complete*); WiFi (Metron MRD) | `keeper-vault.v1` type coverage | Property File is dev-complete upstream **now** — add it to vault family schema/diff in the next manifest release; KSM roadmap explicitly lists Property File support for SDK/CLI/Commander. |
| **Certificate Lifecycle Management** (Neeraj, ⬛) + x.509 SSH rotation gaps | none today — greenfield | Strong candidate for a new family (`certificate-lifecycle.v1`): certs-as-code is exactly the manifest model. Propose early. |
| **EPM Phases II–IV** — ZTNA policies, emergency access, time-limited elevation, AD/Entra dynamic collections | `epm-policy.v1` (live) covers current policy shape only | Schema expansion per phase; ZTNA/network-access policies (also Craig's R&D item) map to a new family. |
| **SCIM support for Admin role** (Patrick, ⬛) + Automator SAML role/team assignment | Known manifest gap: no admin-role assignment surface in `keeper-scim.v1` / enterprise handler | Extend scim + automator families when the Automator key-exchange ships. |
| **ARAM V2** — encrypted payloads, MCP/agent event types, KSM/PAM filters (Eva, 🔄🎨) | `keeper-siem.v1` models today's event routing | Update siem family for new event types/filters; adopt MCP event types (see §2.2). |
| **pam cnapp** (KC-1290, In Progress) | — | Future `cnapp.v1` family (already tracked in COMPATIBILITY_ACTION_PLAN.md). |
| **"pam execute"** — run any command on targets (Craig's Commander list) | — | Natural manifest extension: declarative task/runbook execution against PAM targets; watch the jira. |
| **PAM Rotation Gaps** — DCOM/COM/SCOM, WSFC, IPv6 (DR-1109), x.509 SSH (Neeraj, ⬛) | rotation coverage limits inherited from Gateway | Mostly transparent to manifest (Gateway-side); verify `rotation-policy.v1` settings schema absorbs any new options. Keep the KC-1342 cron-normalization fix (CMP-103) in place. |
| **Gateway scaling UI** (blocked by PG-249) + detailed gateway info | `gateway-ha.v1` is preview | Scaling parameters become manifest-manageable once the graph API lands. |

## 4. Roadmap changes that threaten manifest stability (watch list)

1. **Nested Shared Folders completion** (Patrick, top initiative, 🔄) — NSF semantics across all clients will change sharing behavior manifest diffs against. `sharing_diff.py` (1,303 lines, MI grade C) is the single riskiest file to adapt. **Do the Phase-5 refactor of the sharing domain before NSF-driven changes arrive**, and add NSF fixtures to the sharing tests.
2. **CBC→GCM + RSA→EC final push** (Rainer, 🔄) — Commander pin churn; KSM "replace CBC with GCM" affects the `ksm` extra. Expect at least one Commander minor bump with crypto-path changes; budget a full pin-churn review (not just patch smoke).
3. **Commander 19.x** — with 18.0.x shipping near-weekly (18.0.0 May 1 → 18.0.10 by early July), a major bump inside 6–12 months is plausible; the pin policy already predicts in-process class renames. The Admin API provider (§3) is the long-term hedge.
4. **KeeperDB MCP, KCM CLI wrappers ("Claude Code" wrapper), Desktop Bridge** — more agent surfaces appearing across products; without the §2.2 positioning work, "Keeper + MCP" fragments into 3–4 unaligned stories.

## 5. Recommended actions (priority order)

1. **Terraform provider alignment decision** with Craig/Metron — manifest as the engine, before provider work starts (§2.1).
2. **MCP positioning + ARAM event alignment** with AI team (AI-388) and Eva (ARAM V2) (§2.2).
3. **Inject manifest requirements into the Advanced Workflow spec** (writer + JSON readback) while it's still pre-design (§3).
4. **Add Property File record type** to `keeper-vault.v1` — upstream is dev-complete today (§3).
5. **Pitch `migrate scan` to Chitro** as the NHI free-local-tool seed (§2.3).
6. **Refactor `sharing_diff.py` and `ksm.py` ahead of NSF / KSM-V2 churn** (already MNT-302/MNT-308 in REMEDIATION_PLAN.md — raise their priority).
7. **Dogfooding proposal to DevOps** (SYS-3632/SYS-5003): manifest-managed tenant config with drift-watch in CI (§1).
8. **Stakeholder seat in HA Service Mode design** (Presidio ask) (§2.4).
9. **Propose `certificate-lifecycle.v1`** family concept to Neeraj alongside the CLM initiative (§3).

## 6. Sources

- Top Initiatives document (user-provided, July 5, 2026)
- Jira: [AI-388 Keeper Desktop MCP](https://keeper.atlassian.net/browse/AI-388) (Doing), [KC-1230](https://keeper.atlassian.net/browse/KC-1230) (Done), [KC-1290 pam cnapp](https://keeper.atlassian.net/browse/KC-1290) (In Progress), [KC-1342 Quartz cron](https://keeper.atlassian.net/browse/KC-1342) (Backlog)
- Confluence: Keeper Commander Offline Mode (Self-Hosted Secrets Service), Generating NHI Report (Internal)
- Repo: docs/capabilities/{COMPATIBILITY,COMMANDER,COMMANDER_COVERAGE,CAPABILITY_MATRIX}.md, keeper-manifest-mcp-server, terraform/, keeper_manifest/cli
- Upstream: keepercommander PyPI release history (18.0.0 → 18.0.10)
