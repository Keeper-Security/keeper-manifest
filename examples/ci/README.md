# CI Integration Examples

Demonstrates keeper-manifest's CI/CD native integration capabilities.

## GitHub Actions workflow

Generate with:

```bash
keeper-manifest generate-workflow --platform github \
  --manifest manifests/prod-pam.yaml \
  --output .github/workflows/keeper-manifest.yml
```

The output file (`github-actions.yml` below) shows a credentialed drift check
on `main` only when GitHub reports a protected ref. It does not run on pull requests or
manually selected refs. Configure scoped `KSM_CONFIG`,
`KEEPER_MANIFEST_KSM_CREDS_RECORD_UID`, and a reviewed
`KEEPER_DECLARATIVE_FOLDER` UID as secrets.

Before enabling the job, commit `keeper-manifest-requirements.lock` containing
an exact Keeper Manifest release **and all transitive dependencies with hashes**.
For example, write `keeper-manifest==X.Y.Z` to `keeper-manifest.in`, then run
`uv pip compile --python-version 3.11 --generate-hashes keeper-manifest.in -o keeper-manifest-requirements.lock`.
Review and refresh the lock when upgrading; the generated job fails closed if
the lock is absent or incomplete. Keep PR validation on the mock provider in a
separate uncredentialed job.

## GitLab CI pipeline

Generate with:

```bash
keeper-manifest generate-workflow --platform gitlab \
  --manifest manifests/prod-pam.yaml --output .gitlab-ci.yml
```

## Exit codes for CI gates

| Code | Meaning | CI action |
|------|---------|-----------|
| 0 | Clean - no drift | Pass |
| 1 | Unexpected error | Fail |
| 2 | Changes or drift found (`plan`, `diff`, `ci-check`); schema error (`validate`) | Fail or notify |
| 3 | Broken reference in the manifest | Fail |
| 4 | Conflict with something Keeper Manifest does not own | Fail |
| 5 | Provider or capability error | Fail |
