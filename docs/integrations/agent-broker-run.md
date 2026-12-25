---
description: Inject scoped credentials into child processes safely.
---

# Agent Broker (run)

## Agent broker (`run`) - hand a process credentials, safely

> **Preview.** The broker cannot mint credentials limited to one run yet. A normal run stops with exit code `2`. To go further you must set `KEEPER_MANIFEST_RUN_ALLOW_PASSTHROUGH=1`, which gives the child process your existing KSM configuration. The manifest's scope and time limit are then **not** enforced.

`keeper-manifest run` is a credential broker. It resolves a manifest-governed identity (`ai-token.v1` or `keeper-ai-policy.v1`), enforces scope and duration policy, and then replaces itself with your command.

```bash
keeper-manifest run \
  --identity ci-deployer \
  --manifest acme-ai-tokens.yaml \
  -- ./deploy.sh
```

Everything after `--` is the command run under the declared identity. `keeper-run` is a raw Commander passthrough; it does not accept notation-to-environment `--map` options. Use the `run --identity ... --manifest ... -- command` form above for brokered environment injection.

### Why use it

* CI jobs and AI agents need secrets at runtime.
* You want a reviewed record of which identity runs what.
* You do not want the value printed to a log or written to `.env`.

### What it does for safety

* **Scrubs ambient env.** Existing `KEEPER_MANIFEST_*` values are removed.
* **Redacts sensitive argv.** Known secret flags are redacted in audit output.
* **Fails closed on audit sink errors.** If `--audit-sink` fails, the run aborts.
* **Makes passthrough opt-in.** Ambient credential passthrough requires `KEEPER_MANIFEST_RUN_ALLOW_PASSTHROUGH=1`.
* **Records a time limit.** `--max-seconds N` lowers the declared limit. It is not enforced in passthrough mode.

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

### Gotchas

* Declare the workload identity in `--manifest` and select it with `--identity`, not in child argv.
* Set `--audit-sink` in regulated environments.
* This feature is bundled with Keeper Manifest on purpose.
