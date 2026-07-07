---
description: Inject scoped credentials into child processes safely.
---

# Agent Broker (run)

## Agent broker (`run`) — hand a process credentials, safely

`keeper-manifest run` is a credential broker. It resolves a scoped credential, injects it into a child process environment, runs the process, and cleans up.

```bash
keeper-manifest run --token ksm://acme-ksm/deploy-key -- ./deploy.sh
```

Everything after `--` is the command to run with the injected credential.

### Why use it

* CI jobs and AI agents need secrets at runtime.
* You want the secret scoped to one process.
* You do not want the value printed to a log.

### What it does for safety

* **Scrubs ambient env.** Existing `KEEPER_MANIFEST_*` values are removed.
* **Redacts sensitive argv.** Known secret flags are redacted in audit output.
* **Fails closed on audit sink errors.** If `--audit-sink` fails, the run aborts.
* **Makes passthrough opt-in.** Ambient credential passthrough requires `KEEPER_MANIFEST_RUN_ALLOW_PASSTHROUGH=1`.
* **Supports time-boxing.** `--max-seconds N` caps runtime.

### Examples

```bash
keeper-manifest run --token ksm://acme-ksm/deploy-key --max-seconds 600 -- ./deploy.sh
keeper-manifest run --token ai-token://acme/agent-readonly -- python agent_task.py
```

### Honest limitation

`run` cannot yet mint truly scoped KSM credentials because the public scoped-client API is not available. By default it fails closed rather than pretending.

### Gotchas

* Put the credential in `--token`, not in child argv.
* Set `--audit-sink` in regulated environments.
* This feature is bundled with Keeper Manifest on purpose.
