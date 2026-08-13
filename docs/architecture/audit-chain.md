# Audit Chain

Legacy migration audit logs are newline-delimited JSON objects. Each object contains
the previous line hash in `prev_hash` and a `signature` field that is currently
the SHA256 digest of the JSON object excluding `signature`. Keeper Manifest verifies this
chain before consuming run-dir content and now exposes `keeper-manifest audit explain` for
line-by-line forensics.

**Figure 1. SHA256 audit-chain verification.**

```mermaid
flowchart TD
    L1[Line 1 JSON event<br/>prev_hash = empty]
    S1[signature = sha256(event without signature)]
    H1[line_hash = sha256(raw line 1)]
    L2[Line 2 JSON event<br/>prev_hash = H1]
    S2[signature = sha256(event without signature)]
    H2[line_hash = sha256(raw line 2)]
    L3[Line 3 JSON event<br/>prev_hash = H2]
    S3[signature = sha256(event without signature)]
    H3[line_hash = sha256(raw line 3)]

    L1 --> S1 --> H1 --> L2
    L2 --> S2 --> H2 --> L3
    L3 --> S3 --> H3

    BadSig[Mutated entry<br/>signature mismatch]:::bad
    BadPrev[Broken link<br/>prev_hash mismatch]:::bad
    Trunc[Truncated file<br/>malformed JSON]:::bad

    L1 -. edit content .-> BadSig
    H1 -. stale next prev_hash .-> BadPrev
    L3 -. cut bytes .-> Trunc

    classDef bad fill:#ffe0e0,stroke:#a40000,color:#3a0000;
```

This chain is local tamper evidence, not a full origin signature. It detects
line edits, reordered events, stale links, and malformed/truncated entries. The
OUTPUT_CONTRACT v1.2 minisign sidecar signs `SHA256SUMS.txt` to add an external
trust anchor for whole-run-dir replacement.

## CLI

```bash
keeper-manifest audit explain run-dir/audit.log --summary
```

The command exits `0` when the chain verifies and `5` when any line fails. The
summary mode reports operation counts, time span, and suspicious patterns.

## See also

- [Data flow](data-flow.md) for how audit verification fits into run-dir import and MCP wrappers.
- [I3 audit-chain extension](../security/AUDIT_CHAIN_EXTENSION.md) for `keeper_tenant_migrate` v1.7.6 verbs and the `audit.undo.log` sidecar walk.
- [ADR-0007](../adr/ADR-0007-audit-log-sha256-chain.md) for the accepted audit-chain decision.
- [Require output signature](../security/require-output-signature.md) for the external trust-anchor implementation.
