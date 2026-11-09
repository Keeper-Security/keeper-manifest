---
description: Inject scoped credentials into child processes safely.
---

# Agent Broker (run)

## Agent broker (`run`) - hand a process credentials, safely

`keeper-manifest run` is a credential broker. It resolves a manifest-governed identity (`ai-token.v1` or `keeper-ai-policy.v1`), enforces scope and duration policy, injects the resolved environment into a child process, runs the process, and cleans up.

```bash
keeper-manifest run \
  --identity ci-deployer \
  --manifest acme-ai-tokens.yaml \
  -- ./deploy.sh
```

Everything after `--` is the command to run with the brokered identity. For direct `keeper://` notation mapping without an `ai-token.v1` policy manifest, use `keeper-manifest keeper-run`:

```bash
keeper-manifest keeper-run \
  --map DEPLOY_TOKEN=keeper://RECORD_UID/field/password \
  -- ./deploy.sh
```

### Why use it

* CI jobs and AI agents need secrets at runtime.
* You want the secret scoped to one process and time-boxed.
* You do not want the value printed to a log or written to `.env`.

### What it does for safety

* **Scrubs ambient env.** Existing `KEEPER_MANIFEST_*` values are removed.
* **Redacts sensitive argv.** Known secret flags are redacted in audit output.
* **Fails closed on audit sink errors.** If `--audit-sink` fails, the run aborts.
* **Makes passthrough opt-in.** Ambient credential passthrough requires `KEEPER_MANIFEST_RUN_ALLOW_PASSTHROUGH=1`.
* **Supports time-boxing.** `--max-seconds N` caps runtime.

### Examples

```bash
keeper-manifest run \
  --identity ci-deployer \
  --manifest acme-ai-tokens.yaml \
  --max-seconds 600 \
  --audit-sink ./logs/broker-audit.jsonl \
  -- ./deploy.sh

keeper-manifest run \
  --identity agent-readonly \
  --manifest acme-ai-policy.yaml \
  --dry-run \
  -- python agent_task.py
```

### Honest limitation

`run` cannot yet mint per-record KSM client tokens dynamically unless the upstream KSM scoped-client API is enabled; ambient credential passthrough is fail-closed unless `KEEPER_MANIFEST_RUN_ALLOW_PASSTHROUGH=1` is set explicitly.

### Gotchas

* Declare the workload identity in `--manifest` and select it with `--identity`, not in child argv.
* Set `--audit-sink` in regulated environments.
* This feature is bundled with Keeper Manifest on purpose.
