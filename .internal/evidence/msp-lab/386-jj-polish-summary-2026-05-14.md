# JJ — Demo Script + README Polish Summary (2026-05-14)

## DEMO_SCRIPT.md changes
- 6 commit SHA references added (EE `c540d10`, FF `aec4da0`, DD `c6cf41d`, GG `36fda68`, HH `924a2aa`, CC `7e572a7` + II `42c9228`)
- 5 evidence paths added (`381-gg-smoke-all-tools`, `396-hh-governance-summary`, `369-ii-stub-upgrade-summary`, `383-gg-smoke-summary`, `INDEX.md` rows 04/08 sharpened)
- 1 stale reference fixed: "deploy token" → "PAM Rotator KSM App / rec.pam-rot-ksm" (MEDIUM from Q7 audit; aligns prompt with `acme-pam-mcp-view.yaml`)
- 1 vague version string fixed: `X.Y.Z` → `0.1.0`
- 1 closing Say updated: "Wave 2 delivered" → explicit Wave 2 (CC/DD/EE/FF) + Wave 3 (GG/HH/II) attribution
- Storyline coherence: PASS (no `apply_manifest` MCP tool references; `apply` CLI verb is correct and live; BLOCKERs/HIGHs from Q7 already fixed in `0728033`)
- Final line count: 139

## README.md changes
- 1 stale DSK reference fixed: "source migration ~95% complete pre-Wave 2; Wave 2 closes the gap" → "source migration complete (Wave 2 + Wave 3; all gaps closed)"
- 1 "deploy token" reference fixed in Governance MCP example (aligns with DEMO_SCRIPT fix)
- 0 raw DSK-as-separate-product references found (existing "DSK prototype fully absorbed" is correct historical context)
- 0 `keeper_sdk` / `keeper-sdk` stale import names found
- Version `0.1.0` matches `pyproject.toml` — no change needed
- `pip install keeper-manifest[mcp]` matches EE's `pyproject.toml` `[mcp]` extra — no change needed
- CLI examples spot-checked: `validate`, `plan`, `apply`, `mcp serve` — all match `keeper-manifest --help`
- Final line count: 197 (unchanged; fixes were in-place swaps)

## LLM_SCAFFOLD.md
- Updated: heading "Wave 2 in progress" → "Wave 2 + Wave 3 COMPLETE"
- Table updated: statuses "In flight" / "Pending" → "Done" for all Wave 2 rows; commit SHAs added
- Wave 3 rows added: GG (`36fda68`), HH (`924a2aa`), II (`42c9228`) with evidence ranges
- Final line count: 151

## Storyline coherence audit (DEMO_SCRIPT.md)
- Arc: problem → families → governance climax → dogfood proof — LOGICAL
- `apply_manifest` MCP tool: NOT present (correctly dropped; CLI `apply` verb used instead — live)
- Hedging language: none remaining (removed `X.Y.Z`, "today's live apply run" kept as demo-day-accurate, no "should work" / "may" / "approximately")
- Timing: 7 min is tight; Acts 1-4 each have clear time budgets; no scope bloat introduced
- Q7 audit MEDIUM/LOW items addressed: "deploy token" (MEDIUM) fixed; remaining LOWs (legacy test name, git sync) are out-of-scope for doc polish

## Pre-existing fixes (Q7 commit `0728033`, not JJ work)
- `01-msp-environment.yaml` → `00-msp-environment.yaml` (BLOCKER)
- JSON `"status":"changes_pending"` expectation reconciled (BLOCKER)
- Exit-code sentence clarified (HIGH)
- Test count `38` / `61+` → `37 passed, 1 deselected` (HIGH)
- README governance stubs "Two pending" → "Seven with live wrappers" (HIGH)
- README `python -m` PATH fallback note added (HIGH)
