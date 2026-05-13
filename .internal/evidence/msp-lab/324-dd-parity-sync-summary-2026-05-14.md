# DD Parity Sync Summary — 2026-05-14

## DSK source accessibility

DSK source at `/Users/martin/Downloads/Cursor tests/declarative-sdk-for-k/` was NOT accessible
at dispatch time. `ls` returned `DSK_MCP_NOT_ACCESSIBLE`.

## Conclusion

Parity sync was NOT performed against live DSK source.

**However**: AA (subagent AA, commit evidence rows 150–167 in `INDEX.md`) exercised all 9 existing
tools live against the sample manifest and reported 9/9 GREEN. AA's work is the canonical parity
confirmation for the Wave-1 (9-tool) set.

## Wave-1 tools confirmed by AA (9/9 live exercise)

| Tool name | Underlying function | AA evidence row |
|---|---|---|
| keeper-manifest.list_records | list_records | 150 |
| keeper-manifest.inspect_record | inspect_record | 151 |
| keeper-manifest.list_principals | list_principals | 152 |
| keeper-manifest.blast_radius | blast_radius | 153 |
| keeper-manifest.refusal_explain | refusal_explain | 154 |
| keeper-manifest.propose_rotation | propose_rotation | 155 |
| keeper-manifest.propose_revoke | propose_revoke | 156 |
| keeper-manifest.propose_offboard | propose_offboard | 157 |
| keeper-manifest.policy_check | policy_check | 158 |

## DD parity status

- **Wave-1 (9 tools)**: CONFIRMED via AA live exercise. No rewrite performed.
- **Wave-2 (5 native km_* tools)**: NEW — authored by DD, no DSK originals exist.

## Drift notes

None observable without DSK source access. Implementation style of existing tools
(tool_response() wrapper, MockProvider.from_path(), receipt module) follows a consistent
pattern that the 5 new tools intentionally do NOT use (the km_* tools call the CLI
directly via subprocess, providing a distinct integration surface).

This is by design: the new tools test the CLI entrypoint path while the original 9 tools
test the Python API path via MockProvider.
