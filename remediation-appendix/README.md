# Remediation Appendix Snapshots

> **Comparability warning (2026-07-27 regen):** These are point-in-time snapshots
> regenerated on 2026-07-27. The **ruff-extended** and **bandit** counts are **not
> comparable** to the 2026-07-02 baseline in `REMEDIATION_PLAN.md`: the extended
> run uses `--select ALL` (the July baseline used a narrower rule selection), and
> the bandit run covers a broader tree (108,036 LOC vs 87,374). **Radon cc** and
> **radon mi** counts *are* comparable across both dates. Each appendix file's
> header records the exact command used, so any snapshot is reproducible.

These files are point-in-time evidence snapshots referenced by `REMEDIATION_PLAN.md`.

**Tracked in git (small, durable):**

- `appendix-ruff-default.txt` → `.venv-e2e/bin/python -m ruff check . 2>&1`
- `appendix-radon-complexity.txt` → `.venv-e2e/bin/python -m radon cc keeper_manifest -nD -s 2>&1`
- `appendix-radon-maintainability.txt` → `.venv-e2e/bin/python -m radon mi keeper_manifest -nC -s 2>&1`

**Intentionally not tracked in git** — `appendix-ruff-extended.txt` and
`appendix-bandit.txt` are large regenerable dumps (30k+ and 11k+ lines). Regenerate
on demand from repo root:

```bash
.venv-e2e/bin/python -m ruff check . --select ALL > remediation-appendix/appendix-ruff-extended.txt 2>&1
.venv-e2e/bin/python -m bandit -r . -x ./.venv,./.venv-e2e,./build,./tests > remediation-appendix/appendix-bandit.txt 2>&1
```

**Headline counts as of 2026-07-27** (magnitude without regenerating):

- Ruff extended (`--select ALL`): 30,403 findings
- Bandit: 1,022 findings (15 Medium, 1,007 Low) over 108,036 LOC
