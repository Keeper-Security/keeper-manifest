---
description: Detect and report drift between Git and the live tenant.
---

# Drift Watch

## drift-watch - know the moment your tenant stops matching Git

`drift-watch` polls your live tenant on a schedule, compares it to your manifests, and tells you when they diverge.

> The daemon never changes your tenant on its own unless you opt into `--auto-apply`.

### Turn it on

Set `KEEPER_MANIFEST_PREVIEW` to a value containing `drift-watch`:

```bash
export KEEPER_MANIFEST_PREVIEW=drift-watch
```

### Watch a manifest and open a pull request on drift

```bash
export KEEPER_MANIFEST_PREVIEW=drift-watch
export GITHUB_TOKEN=ghp_...

keeper-manifest drift-watch manifests/prod-pam.yaml \
  --provider commander \
  --interval 300 \
  --github-repo "your-org/tenant-manifests" \
  --pr-base main
```

### Alert to Slack or ServiceNow instead

```bash
keeper-manifest drift-watch manifests/prod-pam.yaml \
  --provider commander --interval 300 \
  --slack-webhook "$SLACK_WEBHOOK" \
  --slack-channel "#pam-alerts"

keeper-manifest drift-watch manifests/prod-pam.yaml \
  --provider commander --interval 300 \
  --servicenow-instance dev12345.service-now.com \
  --servicenow-api-key "user:password"
```

### Options

| Option                                           | Meaning                                         |
| ------------------------------------------------ | ----------------------------------------------- |
| `--interval SECONDS`                             | Poll interval. Minimum 10 seconds.              |
| `--provider`                                     | Use `commander` for a live tenant.              |
| `--github-repo owner/repo`                       | Open drift pull requests here.                  |
| `--github-token`                                 | GitHub token. Prefer `GITHUB_TOKEN`.            |
| `--pr-base main`                                 | Base branch for drift pull requests.            |
| `--dry-run`                                      | Suppress pull request creation and auto-apply.  |
| `--slack-webhook` / `--slack-channel`            | Slack alerting.                                 |
| `--servicenow-instance` / `--servicenow-api-key` | ServiceNow ticketing.                           |
| `--auto-apply`                                   | Run `apply` on drifted manifests.               |
| `--require-clean-git`                            | Guard `--auto-apply` with a clean working tree. |

### GitOps auto-remediation

`--auto-apply` closes the loop, but it is fenced:

* Pair it with `--require-clean-git`.
* `--dry-run` always suppresses auto-apply.

```bash
keeper-manifest drift-watch manifests/prod-pam.yaml \
  --provider commander --interval 300 \
  --auto-apply --require-clean-git
```

### MSP tip

Run one watcher per managed company so drift is attributed to the right customer.

### Gotchas

* The preview gate is required every time.
* Default behavior is detect and notify only.
* Install the sibling package with `uv pip install keeper-manifest-drift-watch`.
