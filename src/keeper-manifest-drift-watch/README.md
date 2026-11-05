# keeper-manifest-drift-watch

Drift-detection daemon for [Keeper Manifest](https://github.com/Keeper-Security/keeper-manifest) tenants.

Polls the live tenant on a schedule, compares to git-tracked manifests, and either:

- Opens a GitHub Pull Request with a one-line fix proposal, **or**
- Posts a structured Slack message with the diff summary, **or**
- Files a ServiceNow ticket with the same payload.

The daemon never applies changes itself - it surfaces drift so a human
(or another approved automation) can decide.

## Install

```bash
uv pip install keeper-manifest-drift-watch
```

The `keeper-manifest` main distribution ships the `keeper-manifest drift-watch`
CLI verb, which auto-detects this package and dispatches to it.

## Preview gate

The CLI is gated behind `KEEPER_MANIFEST_PREVIEW=drift-watch` so that the
daemon's outbound side-effects (PRs, Slack posts, ServiceNow tickets)
require explicit operator opt-in. A bare `KEEPER_MANIFEST_PREVIEW=1` is
**not** sufficient - the substring `drift-watch` must be present.

## Programmatic use

```python
from keeper_manifest_drift_watch.drift_watch import WatchConfig, watch_loop

cfg = WatchConfig(
    manifest_paths=["manifests/prod-pam.yaml"],
    interval=300,                      # seconds between polls
    github_repo="Keeper-Security/our-tenant-manifests",
    github_token="ghp_...",
    pr_base="main",
    dry_run=False,
)
watch_loop(cfg)
```

## Subprocess contract

`watch_loop` invokes `keeper-manifest plan --json` per manifest,
parses the JSON envelope, and treats:

- exit `0` → no drift
- exit `2` → drift detected; emit a remediation handoff
- exit `4` → conflict; log and skip
- exit `5` → provider/capability error; log and skip

Timeouts (defaults - env-overridable):

| Operation | Default | Env override |
|---|---|---|
| `keeper-manifest plan` | 120 s | `KEEPER_MANIFEST_PLAN_TIMEOUT_SECONDS` |
| `git fetch` / `git push` | 60 s | (not env-overridable) |
| `gh pr create` | 60 s | (not env-overridable) |
| ServiceNow response read | 1 MiB | (not env-overridable) |

## License

MIT - see the parent repository.
