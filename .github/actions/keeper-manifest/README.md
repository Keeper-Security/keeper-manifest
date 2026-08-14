# Keeper Manifest GitHub Action

Runs `keeper-manifest validate`, `plan`, `apply`, or `diff` against a Keeper PAM manifest
in your CI pipeline.

## Quick start

```yaml
- uses: Keeper-Security/keeper-manifest/.github/actions/keeper-manifest@a936ce421ad5af703fe23cec9077cdd5a894038d
  with:
    manifest-path: path/to/environment.yaml
    command: plan
```

## Inputs

| Input | Required | Default | Description |
|---|---|---|---|
| `manifest-path` | yes | - | Path to Keeper Manifest manifest YAML |
| `command` | no | `plan` | `validate` / `plan` / `apply` / `diff` |
| `dry-run` | no | `true` | Pass `--dry-run` to `apply` |
| `keeper-email` | no | - | Keeper email (live runs only) |
| `keeper-password` | no | - | Keeper password (live runs only) |
| `keeper-totp-secret` | no | - | Keeper TOTP secret (live runs only) |
| `python-version` | no | `3.11` | Python version |
| `keeper-manifest-version` | no | `v0.1.0` | Immutable release version to install |

## Outputs

| Output | Description |
|---|---|
| `plan-summary` | JSON `{create, update, delete, conflict, noop}` |
| `exit-code` | Keeper Manifest exit code (see "Exit code semantics" below) |

## Exit code semantics

| Code | Meaning |
|---|---|
| 0 | Clean / no changes |
| 2 | Changes present (`plan`/`diff`) - not an error, use `continue-on-error: true` |
| 3 | Unresolved uid_ref / cycle |
| 4 | Plan conflicts |
| 5 | Provider / capability error |

## Security note

Inject credentials via GitHub Actions secrets only - never hardcode them in workflow YAML.
For CI-only validate (no live Commander), credentials are not required.

## Example: PR-gated plan

```yaml
- name: Keeper Manifest plan
  id: plan
  uses: Keeper-Security/keeper-manifest/.github/actions/keeper-manifest@a936ce421ad5af703fe23cec9077cdd5a894038d
  with:
    manifest-path: manifests/pam-env.yaml
    command: plan
    keeper-email: ${{ secrets.KEEPER_EMAIL }}
    keeper-password: ${{ secrets.KEEPER_PASSWORD }}
    keeper-totp-secret: ${{ secrets.KEEPER_TOTP_SECRET }}
  continue-on-error: true

- name: Fail on conflict
  if: steps.plan.outputs.exit-code == '4'
  run: exit 1
```

See `.github/workflows/keeper-manifest-plan-on-pr.yml` for the full caller example.
