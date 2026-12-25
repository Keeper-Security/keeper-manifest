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

keeper-manifest --provider commander drift-watch manifests/prod-pam.yaml \
  --interval 300 \
  --github-repo "your-org/tenant-manifests" \
  --pr-base main
```

### Alert to Slack or ServiceNow instead

```bash
keeper-manifest --provider commander drift-watch manifests/prod-pam.yaml \
  --interval 300 \
  --slack-webhook "$SLACK_WEBHOOK" \
  --slack-channel "#pam-alerts"

keeper-manifest --provider commander drift-watch manifests/prod-pam.yaml \
  --interval 300 \
  --servicenow-instance dev12345.service-now.com \
  --servicenow-api-key "user:password"
```

### Options

`--provider commander` is a global flag, so it goes before `drift-watch`.

| Option                                           | Meaning                                         |
| ------------------------------------------------ | ----------------------------------------------- |
| `--interval SECONDS`                             | Poll interval. Minimum 10 seconds.              |
| `--github-repo owner/repo`                       | Open drift pull requests here.                  |
| `--github-token`                                 | GitHub token. Prefer `GITHUB_TOKEN`.            |
| `--pr-base main`                                 | Base branch for drift pull requests.            |
| `--dry-run`                                      | Suppress pull request creation and auto-apply.  |
| `--slack-webhook` / `--slack-channel`            | Slack alerting.                                 |
| `--servicenow-instance` / `--servicenow-api-key` | ServiceNow ticketing.                           |
| `--auto-apply`                                   | Run `apply` on drifted manifests.               |
| `--require-clean-git`                            | Guard `--auto-apply` with a clean working tree. |
| `--state-file PATH`                              | Explicit `0600` JSON health/dedup state path (`KEEPER_MANIFEST_DRIFT_WATCH_STATE_FILE`). |
| `--dedup-ttl-seconds SECONDS`                    | Per-destination deduplication TTL in seconds (`KEEPER_MANIFEST_DRIFT_WATCH_DEDUP_TTL_SECONDS`, default `86400`). |

### Plan envelope validation and persisted health state

`keeper-manifest plan --json` (and `--format json`) emits `"schema": "keeper-plan-result.v1"` alongside `manifest_name`, `summary`, `warnings`, `order`, and `changes` (exit `0` clean, `2` changes, `4` conflict). `drift-watch` validates `keeper-plan-result.v1` (plus a strict 5-key versionless legacy envelope), verifies non-negative integer summary counts against change rows, and rejects unknown versions, malformed rows, or mismatched exit codes before running any outbound notifications.

Health and delivery deduplication state is written atomically (`0600`, `O_NOFOLLOW`, bounded to `1 MiB`) using `"schema": "keeper-drift-watch-state.v1"`. When `--state-file` is omitted, state defaults to an isolated per-repository/manifest file under `$KEEPER_MANIFEST_DRIFT_WATCH_STATE_DIR`, `$XDG_STATE_HOME/keeper-manifest/drift-watch`, or `~/.keeper/drift-watch/state-<sha256>.json` (`0700` directory). No credentials or raw plan payloads are persisted.

### Per-channel retry, deduplication, and limits

* Successful deliveries are recorded independently per destination (`slack`, `servicenow`, `github_pr`) using the SHA-256 fingerprint of the validated redacted plan intent.
* If one channel fails (for example a temporary Slack webhook error), only the failed channel retries on the next poll while already-delivered channels remain suppressed within `--dedup-ttl-seconds`.
* Plan errors and state-read/write failures record `healthy: false` without triggering adaptive clean-poll `1.5x` backoff and without clearing unresolved drift history; a verified clean poll (`exit 0`) clears active drift so subsequent re-drift alerts again.
* Redacted secret values (`***REDACTED***`) in `plan --json` output cannot be distinguished by consumer-side hashing when all visible metadata and keys are identical.
* Delivery is at-least-once across an abrupt process crash occurring after an external HTTP or `gh pr create` call succeeds and before the local atomic state rename completes, which can produce at most one duplicate alert on restart.
* Persisted state never grants `--auto-apply`, bypasses `--dry-run` or `--require-clean-git`, or circumvents the CLI `FileLock` and journal lifecycle.
* Local Git operations disable pager output, repository hooks (via an empty `0700` temporary `core.hooksPath` directory), and `core.fsmonitor`, pass `--no-verify` on `git commit` and `git push`, and strip `GITHUB_TOKEN`/`GH_TOKEN` from `check-ref-format`, `status`, `checkout`, and `commit` so GitHub tokens are scoped strictly to `git push` and `gh pr create`.

### GitOps auto-remediation

`--auto-apply` closes the loop, but it is fenced:

* Pair it with `--require-clean-git`.
* `--dry-run` always suppresses auto-apply.

```bash
keeper-manifest --provider commander drift-watch manifests/prod-pam.yaml \
  --interval 300 \
  --auto-apply --require-clean-git
```

### MSP tip

Run one watcher per managed company so drift is attributed to the right customer.

### Gotchas

* The preview gate is required every time.
* Default behavior is detect and notify only.
* Install the companion package in the same environment as the CLI. See [Installation](../start/INSTALLATION.md#companion-packages).
* The preview gate needs the text `drift-watch`. `KEEPER_MANIFEST_PREVIEW=1` is not enough.
