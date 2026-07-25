# Dogfood harness (offline)

`run_dogfood.sh` exercises `validate` + `plan --provider mock` on bundled examples using `.venv-e2e/bin/python`.

- Plan exit code **2** with `summary.conflict == 0` counts as **PASS** (pending changes only).
- PAM-heavy manifests are **SKIP** under mock (vault-only offline path).
- Evidence lands under `/tmp/km-dogfood-evidence-*` with `SUMMARY.md`.

```bash
bash scripts/dogfood/run_dogfood.sh
```
