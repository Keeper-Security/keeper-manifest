# `.github/` automation root

CI and release workflows for `keeper-manifest`.

## Files

| Path | Role |
|---|---|
| `workflows/ci.yml` | CI: ruff + mypy + pytest 3.11/3.12/3.13 + examples job + drift-check (against upstream Commander) + build + `twine check`. Required for merge. |
| `workflows/publish.yml` | `on: release: published` → builds `dist/*`, runs `twine check`, uploads to GitHub Release via `gh release upload`. PyPI publish via OIDC Trusted Publisher. |
| `workflows/keeper-manifest-sbom-pipeline.yml` | Generates an SBOM without secrets, publishes it to Manifest Cyber, and links it to the NEXT or PROD product. |
| `workflows/commander-bump.yml` | Privilege-separated upstream Commander bump (`prepare` read-only extraction -> `publish` validated GraphQL commit + PR). |
| `workflows/release-please.yml` | Uses `GITHUB_TOKEN` to create releases and explicitly dispatch release PR validation, finalization, publication, and SBOM; merge remains subject to organization review policy. |
| `ISSUE_TEMPLATE/bug_report.md` | Public bug report form with manifest/provider/version/reproducer fields. |
| `ISSUE_TEMPLATE/family_request.md` | Family coverage request form for Commander-backed apply support. |
| `ISSUE_TEMPLATE/security.md` | Public non-sensitive security improvement form; vulnerabilities route to `SECURITY.md`. |
| `ISSUE_TEMPLATE/config.yml` | Disables blank issues and links responsible disclosure. |

## Where to land new work

| Change | File |
|---|---|
| New CI gate | `workflows/ci.yml` |
| New release artifact / step | `workflows/publish.yml` + `docs/operations/RELEASING.md` |
| New issue form | `ISSUE_TEMPLATE/` + update this scaffold |

## Hard rules

- Publish workflow MUST `twine check dist/*` before upload; failure
  aborts release.
- Drift-check job pulls upstream Commander at `.commander-pin` SHA -
  keep that file accurate.

## Reconciliation

| Requirement | Status |
|---|---|
| CI matrix 3.11/3.12/3.13 | available |
| GitHub Release asset workflow | available (`publish.yml`) |
| PyPI publish via OIDC Trusted Publisher | available |
