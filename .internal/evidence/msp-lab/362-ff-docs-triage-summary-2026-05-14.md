# docs/ triage — DSK → keeper-manifest (2026-05-14)

**Author:** subagent FF (documentation + triage)
**Method:** live diff of DSK docs/ vs keeper-manifest docs/ using `comm -23` on sorted listings.
**DSK path:** `declarative-sdk-for-k/docs/`
**KM path:** `keeper-manifest-staging/docs/`

Decision key:
- **PORT** — content-bearing, no equivalent in keeper-manifest; copy to `docs/`.
- **MERGE** — DSK version has value but an equivalent file already exists in KM; best parts should be folded in.
- **DROP** — prototype-specific artifact (sprint summary, DSK branding, publish mechanics, release snapshot); intentionally omitted.

BB's survey found a 15-file flat-file gap (126 DSK vs 111 KM). Live diff confirms 24 flat files + 2 directories in DSK but not KM. The table below covers all items.

---

## Triage table

| DSK file | Decision | Reason |
|---|---|---|
| `DEPLOYMENT_READINESS.md` | DROP | DSK v2.18.0 deployment readiness snapshot (2026-05-12 sprint branch). Prototype-specific release artifact; superseded by `docs/CAPABILITY_STATUS.md` in KM. |
| `DSK_CAPABILITY_MATRIX.md` | DROP | DSK-branded capability matrix. KM has `docs/CAPABILITY_MATRIX.md` and `docs/KEEPER_MANIFEST_CAPABILITY_MATRIX.md` which are the canonical equivalents. |
| `DSK_NEXT_WORK.md` | DROP | DSK-internal product orchestration queue / backlog. Absorbed into keeper-manifest roadmap and Wave 2 migration plan. |
| `DSK_RUN.md` | DROP | DSK-branded run guide. KM has `docs/KEEPER_MANIFEST_RUN.md` as the equivalent. |
| `F5_SPRINT_SUMMARY.md` | DROP | Internal sprint summary for DSK F5 wave (2026-05-05). Prototype artifact; historical record only. |
| `INTERNAL_PITCH.md` | MERGE | Engineering + product pitch for DSK (audience: Keeper engineering leadership). Positioning content should be reviewed against KM's `docs/PITCH.md` and `docs/POSITIONING.md`; any gaps folded in. No separate file needed. |
| `ISSUE_6_JIT_SUPPORT_BOUNDARY.md` | PORT | Resolved ADR for JIT support boundary (closed 2026-04-30). Design decision record with no equivalent in KM; useful reference for `docs/JIT_ACCESS.md` and `docs/JIT_DESIGN.md` context. |
| `ISSUE_7_GATEWAY_CREATE_PROJECTS_DESIGN.md` | MERGE | Gateway create + projects design decision. Content already reflected in KM's `docs/GATEWAY_CREATE_DESIGN.md`; decision rationale should be folded into that file's header. |
| `KEEPER_DEMO.md` | MERGE | DSK hands-on 10-minute demo for Keeper engineers. Content superseded by new `docs/DEMO_SCRIPT.md` (7-min Craig EOD demo, 2026-05-14). Any unique operator-walkthrough content should be folded in. |
| `KEEPER_SHOWCASE.md` | MERGE | DSK internal 5-7 minute showcase for Keeper leadership. Best parts should be reviewed against KM's `docs/SHOWCASE.md`; unique positioning language absorbed there. |
| `P18_SYNC_UPSTREAM_EXTRACTOR_DECISION.md` | PORT | Decision memo for P18 `sync_upstream.py` extractor expansion (P18a + P18b landed; P18c open). Architectural decision record with no equivalent in KM; relevant for `scripts/sync_upstream.py` maintainers. |
| `PUBLISH-NOW.md` | DROP | DSK PyPI publish mechanics (3-step guide for `dsk` package). Not relevant; keeper-manifest uses a different release process. |
| `SDK_COMPLETION_PLAN.md` | DROP | DSK sprint completion baseline (status: 2026-04-30). Prototype sprint artifact; absorbed into Wave 2 migration work. |
| `SDK_DA_COMPLETION_PLAN.md` | DROP | DSK DA wave completion plan (reconciled 2026-05-05). Prototype sprint artifact; superseded by Wave 2 migration map. |
| `V2_DECISIONS.md` | PORT | Architectural decision record freezing Commander-coverage answers for phases P9–P18. Resolves 6 open questions. Institutional knowledge with no equivalent in KM's `docs/adr/`. |
| `VERIFY_IMPLEMENT_TRUTH_TABLE.md` | PORT | Verify + Implement truth table (2026-04-30). Concrete semantics reference for the `verify`/`implement` verb boundary; no equivalent in KM. |
| `build-status.md` | DROP | mkdocs build status snapshot (GREEN, 2026-05-10, SHA `baab081`). Too transient; CI badge in README is the live equivalent. |
| `mutation-baseline.md` | PORT | Mutation test baseline for the three highest-risk modules in the keeperCMD absorption path (Round 4). Relevant for ongoing test quality governance in keeper-manifest. |
| `onboarding-for-keeper-engineers.md` | MERGE | 30-minute Keeper engineer onboarding guide (references KEEPER_SHOWCASE.md as Step 1). Content should be reviewed against KM's `docs/onboarding.md`; Keeper-engineer-specific steps folded in. |
| `output-contract-v1.2-absorption-runbook.md` | PORT | Runbook for output contract v1.2 absorption. Engineering reference doc with no equivalent in KM. Relevant for `keeper-manifest export` and evidence envelope consumers. |
| `release-2.20.0-readiness.md` | DROP | DSK v2.20.0 release readiness report. Prototype-specific version milestone; not relevant post-absorption. |
| `typing-strict-mode-prep.md` | DROP | `mypy --strict` preparation snapshot (110 errors across 28 files at time of writing). Transient engineering state; not a durable reference. |
| `wave2-migration.md` | DROP | DSK Wave 2 CommanderLibraryProvider migration plan (gated behind `DSK_WAVE2_LIVE=1`). DSK-internal naming; would cause confusion with keeper-manifest's Wave 2 sprint. |
| `wave2-promotion-runbook.md` | DROP | DSK Wave 2 promotion runbook (gate: `DSK_WAVE2_LIVE=1`). Obsolete post-absorption; keeper-manifest has no equivalent gate. |
| `installation/` (dir) | DROP | Contains one file: `library-import-smoke-2026-05-10.md` (smoke test result). Not an installation guide; KM has `docs/INSTALLATION.md`. |
| `operator/` (dir) | DROP | Contains one file: `dependency-prs-merge-order-2026-05-10.md` (DSK-specific PR ordering artifact). KM has its own `docs/operations/` directory. |

---

## Summary

| Decision | Count | Items |
|---|---|---|
| PORT | 6 | ISSUE_6, P18, V2_DECISIONS, VERIFY_IMPLEMENT_TRUTH_TABLE, mutation-baseline, output-contract-v1.2-absorption-runbook |
| MERGE | 5 | INTERNAL_PITCH, ISSUE_7, KEEPER_DEMO, KEEPER_SHOWCASE, onboarding-for-keeper-engineers |
| DROP | 15 | DEPLOYMENT_READINESS, DSK_CAPABILITY_MATRIX, DSK_NEXT_WORK, DSK_RUN, F5_SPRINT_SUMMARY, PUBLISH-NOW, SDK_COMPLETION_PLAN, SDK_DA_COMPLETION_PLAN, build-status, release-2.20.0-readiness, typing-strict-mode-prep, wave2-migration, wave2-promotion-runbook, installation/ (dir), operator/ (dir) |
| **Total** | **26** | 24 flat files + 2 directories in DSK but not in keeper-manifest |

**PORT items require a porting pass** (copy file, update namespace references DSK→keeper-manifest, update any internal links). No PORT items are blockers for the Friday EOD demo.

**MERGE items** should be reviewed by the operator or Sibling-T before Wave 3. None are blocking.
