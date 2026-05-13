# Wave 2 Closure Summary — subagent FF (2026-05-14)

## Deliverables

| Item | Path | Status |
|---|---|---|
| README.md (Craig-grade, ≤200 lines) | `README.md` | DONE — 195 lines (was 247) |
| DEMO_SCRIPT.md (7-min Craig EOD) | `docs/DEMO_SCRIPT.md` | DONE — replaced 20-min VP Product demo |
| docs/ triage (26 items) | `docs/migration/docs-triage-2026-05-14.md` | DONE — 6 PORT / 5 MERGE / 15 DROP |
| Wave 2 closure note | `docs/migration/dsk-to-keeper-manifest-2026-05-14.md` | DONE — appended (BB content untouched) |

## README changes (247 → 195 lines)

- Merged "Why this exists" into elevator pitch paragraph
- Replaced single pam-environment example with 5 worked examples (MSP, Enterprise, KSM, PAM rotation, Governance via MCP)
- Added "What shipped 2026-05-14" changelog (governance façade, MCP 9→14, schemas, 61 tests)
- Updated install quickstart to include `pip install -e ".[mcp]"` and `mcp serve`
- Trimmed subcommands table to 16 rows; removed duplicative narrative
- Removed outdated DSK-as-separate-project references
- Kept: exit codes table, "What you actually do", "How it fits", "What we are NOT claiming"

## DEMO_SCRIPT.md changes

Previous file: 20-minute VP Product/CTO demo (4 acts × 5 min)
New file: 7-minute Craig Friday EOD demo (4 acts with time budgets)
Decision: REPLACE (different audience, different length, different narrative focus)

New structure:
- Act 1 (1 min): The problem — why declarative PAM matters
- Act 2 (2 min): The families — validate + plan + MSP 5-NOOP live proof
- Act 3 (2 min): Governance climax — with-mcp-view.sh + Cursor agent + blast_radius + propose_revoke
- Act 4 (2 min): Dogfood proof — 5-MC MSP NOOP + governance imports + 38-test green

## docs/ triage summary

DSK has ~126 docs items; keeper-manifest has ~111 — live diff found 26 items in DSK not in KM.
6 PORT (content-bearing ADRs and runbooks with no KM equivalent)
5 MERGE (content superseded by existing KM files; best parts to be folded in)
15 DROP (prototype artifacts: sprint summaries, DSK-branded guides, transient snapshots)

## Wave 2 complete

All 4 Wave 2 subagents returned. Total: CC (23 tests) + DD (38 tests) + EE (install confirmed) + FF (docs).
Outstanding: keeper-ksm.v1 + msp-target-admin-bootstrap.v1 stubs unblock when Sibling-D Y₁/Y₂ land.
Wave 3 gate: parent GO + ZZ admins confirmed.
