# Multi-context apply envelope (MSP + vault)

## Summary

Keeper Manifest now supports a multi-context apply envelope (`keeper-manifest-apply-envelope.v1`)
that sequences MSP and vault manifests in one run. Each context uses its own Commander
auth configuration, and the CLI executes the contexts in a deterministic order (MSP first,
vault second) while preserving existing plan/apply semantics.

## Problem statement

- **Single auth context:** `CommanderCliProvider` uses one `KeeperParams` session per run.
- **Mixed-family manifests:** MSP targets (`msp-environment.v1`, `msp-target-admin-bootstrap.v1`)
  require MSP credentials, while vault/enterprise families require the target MC credentials.
- **Operator workaround today:** split the manifest and run two applies manually.

## Constraints

- Plan/diff behavior must remain deterministic and backward-compatible.
- The safety rules (ownership markers, delete gating, preview flags) stay enforced.
- No new live-tenant behavior should be implied without proof; defaults remain conservative.

## Implementation

### 1) Apply envelope

Introduce a wrapper manifest family (`keeper-manifest-apply-envelope.v1`) that embeds one
manifest per context and materializes each to a temp file for plan/apply.

### 2) Context routing

Context names are fixed:

- **msp**: `msp-environment.v1`, `msp-target-admin-bootstrap.v1`
- **vault**: all non-MSP families (vault + enterprise + PAM)

### 3) Operator inputs

Provide explicit overrides for Commander auth:

- `--context msp=/path/to/commander-config.json`
- `--context vault=ksm:<record-uid>`

If a required context is missing (for non-mock providers), the CLI fails closed.

### 4) Execution flow

1. Validate the envelope and each embedded manifest.
2. For each context, materialize the embedded manifest to a temp file.
3. Apply context-specific auth overrides (`KEEPER_CONFIG` or KSM UID).
4. Plan + apply each context in order (MSP first, vault second).

### 5) Reporting

Plan JSON output includes a per-context summary:

```
result.summary_by_context = {
  "msp": { "create": 1, "update": 0, "delete": 0, "conflict": 0 },
  "vault": { "create": 3, "update": 1, "delete": 0, "conflict": 0 }
}
```

Apply outcomes include a `context` field in their details for traceability.

## Limitations

- Service-mode provider is not supported for the envelope.
- Commander usage requires explicit `--context` overrides; mock allows no overrides.
- The sequence is fail-closed: if MSP fails, vault is not attempted.
