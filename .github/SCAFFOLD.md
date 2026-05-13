# `.github/` automation root

CI and release workflows for `keeper-manifest`.

## Files

| Path | Role |
|---|---|
| `workflows/ci.yml` | CI: ruff + mypy + pytest 3.11/3.12/3.13 + examples job + drift-check (against upstream Commander) + build + `twine check`. Required for merge. |
| `workflows/publish.yml` | `on: release: published` → builds `dist/*`, runs `twine check`, uploads to GitHub Release via `gh release upload`. PyPI publish via OIDC Trusted Publisher. |

## Where to land new work

| Change | File |
|---|---|
| New CI gate | `workflows/ci.yml` |
| New release artifact / step | `workflows/publish.yml` + `docs/RELEASING.md` |

## Hard rules

- Publish workflow MUST `twine check dist/*` before upload; failure
  aborts release.
- Drift-check job pulls upstream Commander at `.commander-pin` SHA —
  keep that file accurate.

## Reconciliation

| Requirement | Status |
|---|---|
| CI matrix 3.11/3.12/3.13 | available |
| GitHub Release asset workflow | available (`publish.yml`) |
| PyPI publish via OIDC Trusted Publisher | available |
