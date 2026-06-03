# CI Integration Examples

Demonstrates keeper-manifest's CI/CD native integration capabilities.

## GitHub Actions workflow

Generate with:

```bash
keeper-manifest generate-workflow --platform github --output .github/workflows/keeper-manifest.yml
```

The output file (`github-actions.yml` below) shows the complete workflow with:
- Manifest validation on every push
- Plan preview on pull requests
- Drift detection on schedule

## GitLab CI pipeline

Generate with:

```bash
keeper-manifest generate-workflow --platform gitlab --output .gitlab-ci.yml
```

## Exit codes for CI gates

| Code | Meaning | CI action |
|------|---------|-----------|
| 0 | Clean — no drift | Pass |
| 1 | Validation error | Fail |
| 2 | Drift detected | Fail or notify |
| 3 | Apply required | Requires approval |
