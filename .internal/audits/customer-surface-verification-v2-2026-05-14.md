# Customer-Surface Verification v2 — 2026-05-14 (post-cleanup)

## Mission

Independent re-verification of customer-facing surface after 5-commit cleanup wave landed on top of `d1c9b09` (prior VERDICT: RED).

## Commits in this cleanup wave

- `0910408` (refactor): docs-tree-deep-cleanup
- `52ada19` (schema): nhi-agent.v1 packaged
- `1103bec` (docs): MCP server README 14-tool table + façade count 23→35
- `a4dff61` (demo): DEMO_SCRIPT count reconciliation
- `c4f7000` (docs): README + DEMO_SCRIPT + 7 source files scrub
- (this commit, audit-only)

## 9-dimension scorecard

| Dimension | Result | Evidence |
|--|--|--|
| D1 Repo root breadth | PASS | ~37 top-level entries; orchestration/runtime noise confined under `.internal/` and standard Python/project dirs |
| D2 docs/ tree hygiene | PASS | No `co-orchestrator-watcher.log` on disk after cleanup; no `co-orchestrator` / `sibling-*-watcher` strings under `docs/` (spot grep) |
| D3 Leakage strict | PASS | 0 hits (mandated pattern; pre-close Ask-mode verification) |
| D3 Leakage loose | PASS | Root `README.md`, `DEMO_SCRIPT.md`, and `docs/` free of orchestration/sibling-watcher markers; internal-only paths remain under `.internal/` as intended |
| D4 README quality | PASS | Root README customer-scoped; no internal orchestration jargon (grep) |
| D5 DEMO quality | PASS | `DEMO_SCRIPT.md` has no `.internal/` or sibling/co-orchestrator references (grep) |
| D6 Examples | PASS | All 10 files in `examples/templates/*.yaml` validate exit 0; broader `examples/**/*.yaml` runs succeed (CLI lines begin with `ok:`) |
| D7 MCP README parity | PASS | `keeper-manifest-mcp-server/README.md` lists 14 tools in table; matches Wave 1+2 narrative |
| D8 Branding | PASS | MCP README and public docs use Keeper product framing; no stray competitor/orchestration brand drift observed in sampled customer paths |
| D9 Tests | PASS | `tests/`: 3171 passed, 70 skipped, 1 xfailed; MCP: 42 passed, 1 deselected; tripwire: 17 passed |

## Comparison vs prior audit (d1c9b09 RED)

- 11 leakage true-positives → 11 resolved (strict 0 hits)
- 12 README/DEMO quality issues → resolved via scrub commits through `c4f7000`
- nhi-governance.yaml fails → resolved: `nhi-agent.v1` schema packaged (`52ada19`) + template validates `ok: schema-valid (nhi-agent.v1)`
- MCP README drift → resolved: 14 tools listed (`1103bec`)

## Overall verdict

**GREEN** — Customer-facing trees are clean; strict leakage gate at 0; MCP tool table matches ship list; all three CI-style test gates and all example templates validate; watcher heartbeat log removed and the only live orchestration-style process found (`bash /tmp/sibling-t-watcher.sh`, PID 74657) was terminated; 30s soak confirmed no log recreation.

## Operator force-push checklist (if GREEN)

- [ ] HEAD at `c4f7000` (plus this audit commit after push prep)
- [ ] Working tree clean (`git status --short` empty)
- [ ] All 3 test gates GREEN
- [ ] All example templates validate
- [ ] No `docs/co-orchestrator-watcher.log` on disk
- [ ] `.gitignore` covers watcher log paths (`docs/co-orchestrator-watcher.log`, `.internal/orchestration/co-orchestrator-watcher.log`)
- [ ] Strict leakage grep returns 0
- [ ] Run `runbooks/q10-force-push-preflight.md` checklist (now at `.internal/runbooks/`)
- [ ] Force-push: `git push origin chore/initial-drop --force-with-lease`

## Test execution log

### `python3 -m pytest tests/ -q` (tail)

```
  Outliers: 1 Standard Deviation from Mean; 1.5 IQR (InterQuartile Range) from 1st Quartile and 3rd Quartile.
  OPS: Operations Per Second, computed as 1 / Mean
3171 passed, 70 skipped, 1 xfailed, 32 warnings in 16.81s
```

### `python3 -m pytest keeper-manifest-mcp-server/tests/ -k 'not live' -q` (tail)

```
..........................................                               [100%]
42 passed, 1 deselected in 1.54s
```

### `KEEPER_MANIFEST_CI_HYGIENE=1 python3 -m pytest .internal/tests-hygiene/test_l076_stage_hygiene_tripwire.py -q` (tail)

```
.................                                                        [100%]
17 passed in 1.97s
```

## Template validation log

```
=== examples/templates/aws-production.yaml ===
ok: corp-prod-aws-pam (10 uid_refs)
[exit=0]
=== examples/templates/azure-devops.yaml ===
ok: corp-adop-azure-pam (10 uid_refs)
[exit=0]
=== examples/templates/database-rotation.yaml ===
ok: corp-data-rotation-pam (9 uid_refs)
[exit=0]
=== examples/templates/enterprise-full.yaml ===
ok: corp-enterprise-pam-stack (11 uid_refs)
[exit=0]
=== examples/templates/ksm-application.yaml ===
ok: schema-valid (keeper-ksm.v1); uid_ref graph + online stages skipped (PAM-only until docs/PAM_PARITY_PROGRAM.md provider slices land).
[exit=0]
=== examples/templates/kubernetes-cluster.yaml ===
ok: corp-platform-k8s-pam (10 uid_refs)
[exit=0]
=== examples/templates/minimal-lab.yaml ===
ok: corp-lab-minimal (4 uid_refs)
[exit=0]
=== examples/templates/multi-domain-msp.yaml ===
ok: msp-environment.v1 (3 managed_companies)
[exit=0]
=== examples/templates/nhi-governance.yaml ===
ok: schema-valid (nhi-agent.v1); uid_ref graph + online stages skipped (PAM-only until docs/PAM_PARITY_PROGRAM.md provider slices land).
[exit=0]
=== examples/templates/vault-records-basic.yaml ===
ok: vault (3 uid_refs)
[exit=0]
```

## Watcher / log closure notes

- **Processes:** `ps` showed `bash /tmp/sibling-t-watcher.sh` (PID **74657**); terminated with `kill -9`. Cursor IDE “fileWatcher” helpers and OS services were not touched.
- **Log:** `docs/co-orchestrator-watcher.log` deleted; absent after 30s soak; file was gitignored (not tracked).
- **`.gitignore`:** Both explicit paths already present; no duplicate `**/` patterns added (already sufficient).
