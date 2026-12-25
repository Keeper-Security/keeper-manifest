# Keeper Manifest GitHub Action (offline review)

This composite action runs `validate`, `plan`, or `diff` with `--provider mock`.
It never accepts Keeper credentials or runs a live apply. Use the separately
reviewed, protected-branch workflow in
[`docs/integrations/GITHUB_ACTIONS.md`](../../../docs/integrations/GITHUB_ACTIONS.md)
for credentialed drift checks; do not attach secrets to PR jobs.

## Quick start

Commit a reviewed `keeper-manifest-requirements.lock` containing an exact
Keeper Manifest release and hashes for every transitive dependency. For example,
put `keeper-manifest==1.0.0` in `keeper-manifest.in`, then run
`uv pip compile --python-version 3.11 --generate-hashes keeper-manifest.in -o keeper-manifest-requirements.lock`.
Regenerate and review this lock on upgrades. The action fails if it is absent.

```yaml
- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
- name: Offline Keeper Manifest plan
  id: plan
  uses: ./.github/actions/keeper-manifest
  with:
    manifest-path: manifests/pam-env.yaml
    command: plan
  continue-on-error: true
- name: Require clean or reviewed drift
  if: steps.plan.outputs.exit-code != '0' && steps.plan.outputs.exit-code != '2'
  run: exit 1
```

For use from another repository, pin a **reviewed commit that includes this
offline-only action** instead of using `@main` or an older action revision.

| Input | Required | Default | Description |
|---|---|---|---|
| `manifest-path` | yes | - | Manifest YAML/JSON path |
| `command` | no | `plan` | Offline `validate`, `plan`, or `diff` only |
| `python-version` | no | `3.11` | Python version |
| `requirements-lock-path` | no | `keeper-manifest-requirements.lock` | Reviewed hash-locked dependency file |

Outputs are a numeric-only `plan-summary` and `exit-code` (0 clean, 2 drift,
3 unresolved references, 4 conflicts, 5 provider/capability error). The
composite action does not echo the raw CLI output to logs or job summaries.
