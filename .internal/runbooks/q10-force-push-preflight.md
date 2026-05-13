# Q10 — Force-push pre-flight (keeper-manifest → GitHub)

Operator-facing **go / no-go** gate for overwriting the GitHub `keeper-manifest` remote with this repository’s history (typically `chore/initial-drop` or the branch agreed with Craig). **Do not run `git push --force` without completing every pre-flight item and explicit human sign-off.**

Local repo root (this sprint): `/Users/martin/Downloads/Cursor tests/keeper-manifest-staging`.

---

## 1. Context & rationale

**Why force-push:** Craig’s review comment reflects what is **currently on GitHub**. That remote was ahead of or divergent from the clean, migration-complete tree assembled in this staging repo. Replacing it with **this** `HEAD` makes GitHub the single source of truth for Friday’s demo and removes stale branches/history that no longer match the absorbed DSK work, Wave 3 MCP/governance landings, and dogfood polish documented in `.internal/orchestration/co-orchestrator-status.md`.

**What is preserved on the remote after force-push:** **Nothing from the previous remote tip survives** on the overwritten ref. Anyone with an old clone must reset or re-clone to the new history.

**What is expected on the remote after a successful push:** The remote branch tip matches **this** repository’s commits — i.e. the full landed sequence through the current `HEAD` (see `git log --oneline` locally), including migration Wave 3 (`37cd50d` and predecessors), Q7 demo fixes (`0728033` from audit `ccdd6c2`), Q14 RR tripwire (`17ee1e8`), L076 CI runbook (`16282e5`), lessons codification (`145e4d8`, `3bb536b`), and co-orchestrator status acknowledgements through the present tip.

---

## 2. Pre-flight gate (must ALL be ✅ before push)

Each line: **status** · **verification** · **expected result**.

| ☐ | Gate | Verification | Expected |
|---|------|--------------|----------|
| ☐ | **1. All offline tracks complete** | Read `.internal/orchestration/co-orchestrator-status.md` → scroll to section **“ALL OFFLINE TRACKS COMPLETE — Friday EOD demo gate”** (~lines 564–577) | Section present; narrative states every sibling offline track done; remaining items are **operator-gated only** (e.g. live smokes, force-push). |
| ☐ | **2. Lessons L073–L085 codified** | `grep -oE '^## L[0-9]+' LESSONS.md \| sort -u \| wc -l` | **13** unique headings (`L073` … `L085`). If `grep -c '^## L0' LESSONS.md` exceeds 13, inspect for **duplicate** lesson blocks (Accidental duplicate headings should be deduped before release). |
| ☐ | **3. DEMO_SCRIPT walkthrough verified** | Walk `docs/DEMO_SCRIPT.md` end-to-end; cross-check Q7 audit `.internal/audits/q7-demo-dry-run-2026-05-14.md` | Q7 **BLOCKER** + **HIGH** items addressed in `0728033`; **MEDIUM**/**LOW** polish either done or explicitly accepted for demo. Storyline matches MSP fixture layout under `demo/msp-lab/manifests/` (not only `examples/`). |
| ☐ | **4. Q14 RR-gate tripwire** | `python3 -m pytest tests/test_subagent_prompt_rr_gate.py -v` | All tests pass (RR markers present in watcher + boot prompts; landed with `17ee1e8`). |
| ☐ | **5. L076 stage-hygiene tripwire** | `KEEPER_MANIFEST_CI_HYGIENE=1 python3 -m pytest tests/test_l076_stage_hygiene_tripwire.py -v` | All pass (scope/history audit; see `.internal/runbooks/l076-ci-activation.md`). |
| ☐ | **6. Working tree clean** | `git status --short` | **Empty** output, or only changes that are **explicitly intentional** and committed before push (no stray `M`/`??` WIP). |
| ☐ | **7. MCP sibling wheel tests** | `cd keeper-manifest-mcp-server && python3 -m pytest -k 'not live' -q` | **37 passed** (1 deselected if using `-k 'not live'` as in Q7 verification notes). |
| ☐ | **8. Main package validate (offline)** | e.g. `keeper-manifest validate examples/templates/minimal-lab.yaml` and `keeper-manifest validate demo/msp-lab/manifests/00-msp-environment.yaml` | Exit code **0** (schema + graph OK). |
| ☐ | **9. No secrets in history** | Manual review: `git log -p --since="2026-05-01"` (or scoped paths) for patterns such as KSM tokens, API keys, `KPV`, Commander passwords, `.env` dumps | **No** credentials; if found, **rotate**, purge from history (separate procedure), **abort** push until clean. |
| ☐ | **10. README current** | Read `README.md` | Mentions **Wave 3–era** capabilities (governance + **14-tool** MCP), `pip install -e ".[mcp]"`, MCP `serve`, and points to quickstart; aligned with `LLM_SCAFFOLD.md` / demo expectations. |

**Pre-flight gate count:** **10** (all must be ✅).

---

## 3. Push command sequence

Use **`--force-with-lease`**, not `--force`: lease fails if the remote ref advanced since your last fetch, which prevents blindly clobbering someone else’s concurrent push.

```bash
cd "/Users/martin/Downloads/Cursor tests/keeper-manifest-staging"

git remote -v
# Expect: `origin` → `git@github.com:.../keeper-manifest.git` (or HTTPS equivalent) — confirm with operator.

git fetch origin
git log --oneline -5
# Confirm local HEAD is exactly the commit intended to become the remote tip.

# Tag before destructive remote update (see §5):
git tag "pre-force-push-2026-05-14" HEAD

# Replace <target-branch> with the agreed branch (e.g. chore/initial-drop).
git push --force-with-lease origin "HEAD:<target-branch>"
```

**`--force-with-lease` vs `--force`:** Both overwrite the remote ref. **Lease** additionally requires the remote ref to still match your **remote-tracking** expectation (from last fetch); **`--force`** does not. Prefer lease for operator safety.

---

## 4. Post-push verification

| ☐ | Check | How |
|---|-------|-----|
| ☐ | **CI green** | GitHub Actions (if enabled) complete successfully on the new `HEAD`. |
| ☐ | **Fresh clone smoke** | Craig (or operator) clones repo, `pip install -e ".[mcp]"`, runs Act 1–2 commands from `docs/DEMO_SCRIPT.md`. |
| ☐ | **Demo storyline** | Full walkthrough matches `docs/DEMO_SCRIPT.md` (Acts, fixtures, expected outputs). |
| ☐ | **MCP sibling** | `keeper-manifest-mcp-server` installs from built wheel / path dep; non-live pytest **37 passed** in CI or clone. |

---

## 5. Rollback plan (if something goes wrong)

- **Local repo:** Your machine still has all commits up to pre-push `HEAD`; force-push does not delete local objects.
- **Remote recovery:** If the wrong ref was pushed, recover using the **pre-push tag** (`pre-force-push-2026-05-14` above), another known-good tag, or a local backup bundle — then force-with-lease again only after operator review.
- **Pre-push habit:** Always create a local tag immediately before pushing (example: `git tag pre-force-push-2026-05-14 HEAD`).

---

## 6. Communication plan

1. **Before** force-push: Notify Craig (Slack/email) that the remote history will be **replaced**; ask holders of old clones to **re-clone** or `fetch` + hard reset to the new tip after announcement.
2. **After** force-push: Send Craig the **new `HEAD` SHA** (and branch name), link to `docs/DEMO_SCRIPT.md` for the walkthrough start, and any CI run URL.

---

## 7. Hard constraints / DO NOT

- **DO NOT** force-push without a human operator’s explicit **“go”**.
- **DO NOT** push to a **different** branch than agreed — verify `<target-branch>` in §3.
- **DO NOT** skip pre-flight gates in §2.
- **DO NOT** leave uncommitted WIP on the machine you push from — **commit or stash** first; gate 6 must be satisfied.

---

## 8. Sign-off line

`Pre-flight verified by: ___________ (operator) at ____ UTC on ____-____`
