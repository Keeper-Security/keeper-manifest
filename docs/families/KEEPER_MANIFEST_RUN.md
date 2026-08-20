# `keeper-manifest run` - exec wrapper with manifest-scoped identity

**Family schema:** `ai-token.v1` (resolved by the run subcommand)  
**Support classification:** upstream-gap for Commander-backed token delivery - see [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) (**`ai-token.v1`, `keeper-ai-policy.v1`:** `AiTokenProvider` / `AiPolicyProvider` are REST/env-endpoint driven; there is no Commander mixin and no confirmed Commander verb for these bundles).

## What this gives you

Declare an AI or automation identity (`ai-token.v1`), then run any command with `keeper-manifest run --identity ... -- ...` so scope and TTL intent live in Git-reviewed YAML instead of ad hoc environment variables. Dry-run mode prints resolved metadata without acquiring secrets or executing the child.

## When you'd reach for it

Reach for this when platform teams want CI or agent workloads to carry auditable, scoped credentials keyed to manifest rows. Backend acquisition routes through REST/env providers until the status table names Commander verbs.

Compare with raw `keeper run`: Manifest run keeps identity, TTL, and scope in Git; raw shortcuts skip governance metadata. Document both paths in onboarding so engineers do not confuse quick ad hoc usage with policy-bound automation.

## Shape

```yaml
schema: ai-token.v1
version: "1"
name: acme-ci-bot
manager: keeper-manifest

tokens:
  - name: ci-bot
    agent_uid_ref: nhi.ci-pipeline-bot
    ttl_seconds: 900
    revocation: any
    audit_log: true
    resources:
      - uid_ref: rec.acme.npm-registry-token
        scope: read
        allow_secret_fetch: true
```

## What's supported today

The CLI `run` subcommand, schema validation for `ai-token.v1`, and provider scaffolding remain valuable for rehearsal. [`KEEPER_MANIFEST_CAPABILITY_MATRIX.md`](../capabilities/KEEPER_MANIFEST_CAPABILITY_MATRIX.md) lists `ai-token.v1` with **`apply(commander)` REST-only** and explains REST/env delivery without Commander mixin - mirror that honest posture.

[`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md) **Not planned (upstream gap)** explicitly covers `ai-token.v1` bundles - do not claim GA Commander apply.

## What's still upstream

Direct `apply(commander)` support for AI credential bundles per the `ai-token.v1` gap line in [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md).

## How it combines

- Pair with **NHI manifests** ([`examples/use-cases/ai-agent-platform/acme-nhi-governance.yaml`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/use-cases/ai-agent-platform/acme-nhi-governance.yaml)) for naming and scope discipline - NHI apply remains upstream per status.
- See [`docs/security/AI_CAPABILITY_TOKENS.md`](../security/AI_CAPABILITY_TOKENS.md) for token schema reference.
- Bootstrap acquisition via `KsmLoginHelper` per [`KSM_INTEGRATION.md`](KSM_INTEGRATION.md).

## Try it

```
keeper-manifest validate examples/agent-kit/keeper-manifest-run-ci-bot.yaml
keeper-manifest run --identity ci-pipeline-bot --manifest examples/agent-kit/keeper-manifest-run-ci-bot.yaml --dry-run -- true
```

## Where to go next

- **Persona walkthrough:** [`docs/use-cases/ai-agent-platform.md`](../use-cases/ai-agent-platform.md)
- **Example folder:** [`examples/agent-kit/`](https://github.com/Keeper-Security/keeper-manifest/blob/main/examples/agent-kit/)
- **Capability status:** [`CAPABILITY_STATUS.md`](../capabilities/CAPABILITY_STATUS.md#preview)

## Design notes

`keeper-manifest run` exec-replaces the process via `os.execvpe`; pre-exec audit JSON therefore lacks child **exit_code** and **duration_seconds** (by design). `--audit-sink` accepts stderr, file paths, or HTTP(S) endpoints. Resolution searches `./`, `./examples/agent-kit/`, `~/.config/keeper-manifest/` for files whose names contain the identity token unless `--manifest` is passed. Configuration errors exit **2**; successful exec passes through child exit codes.

Token manifests keep `max_issuances_per_hour` and TTL tight for CI - runaway jobs exhaust issuance budgets loudly instead of silently reusing long-lived cache entries from helper bugs.

Document wrapper scripts for teams that require post-exec exit codes in the same audit sink - the broker cannot attach them after `exec`.

For GitHub Actions, prefer explicit `keeper-manifest run` steps with `--manifest` pinned to repo-relative paths - implicit search path order surprises monorepos.

Okta/AzureAD federation stories belong in identity docs; this command only brokers secrets once manifests resolve - do not oversell SSO integration here.

Pair with secret scanning rules so `ai-token.v1` files never land in private forks without branch protections - manifests are still sensitive envelopes.

If child processes require additional env injection, document ordering - `keeper-manifest run` wins on credential collisions by design.

Escape hatch: when `run` blocks debugging, fall back to `validate` + manual `keeper login` only in non-prod - never disable auditing to get builds green.
