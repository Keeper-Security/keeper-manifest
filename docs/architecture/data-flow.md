# Data Flow

This page documents two high-risk data flows: importing a keeperCMD run-dir and
verifying a run-dir or rehearsal artifact. The diagrams show the order of reads
and checks because ordering is a security property: Keeper Manifest should not parse
attacker-controlled CSV or JSON before the relevant integrity checks have run.

**Figure 1. `keeper-manifest import-from-keepercmd` data flow.**

```mermaid
sequenceDiagram
    autonumber
    participant O as Operator
    participant D as keeper-manifest import-from-keepercmd
    participant R as keeperCMD run-dir
    participant C as Commander
    participant K as KSM / config

    O->>D: import-from-keepercmd RUN_DIR
    D->>R: require manifest.csv
    D->>R: read audit.log
    D->>D: verify SHA256 JSONL chain
    D->>R: read manifest.csv.sha256
    D->>D: verify CSV sidecar
    D->>R: read SHA256SUMS.txt
    D->>D: verify artifact digests
    D->>R: read inventory.json
    D->>D: check OUTPUT_CONTRACT version
    D->>R: parse manifest.csv rows
    D->>R: read records_export/*.json
    D->>D: detect suspect ownership markers
    D->>K: optional Commander config for custom types
    D->>C: optional marker write when not dry-run
    D-->>O: manifest YAML / adoption summary
```

The import path is fail-closed for integrity and ownership ambiguity. A corrupt
audit chain, bad hash sidecar, unsupported contract version, or suspect marker
above threshold stops the command before adoption. Dry-run mode still performs
the validation checks so CI can exercise the real safety path.

**Figure 2. Run-dir verify / forensics data flow.**

```mermaid
sequenceDiagram
    autonumber
    participant O as Operator / CI
    participant D as keeper-manifest audit explain / keeper_migrate verify
    participant R as run-dir artifacts
    participant C as keeper-migrate CLI

    O->>D: verify or explain RUN_DIR/audit.log
    alt keeper-manifest audit explain
        D->>R: read audit.log
        D->>D: compute expected prev_hash and signatures
        D-->>O: line-by-line chain report
    else keeper_migrate verify
        D->>R: require inventory.json and target_state.json
        D->>C: subprocess with bounded argv and timeout
        C->>R: read migration artifacts
        C-->>D: machine-readable verify output
        D-->>O: normalized result
    end
```

The forensics helper is intentionally local and read-only. It does not attempt
to repair an audit log or infer missing events. Its job is to show where the
hash chain first fails and provide operation counts that make incident triage
faster.

## See also

- [Architecture overview](overview.md) for the high-level component map.
- [Audit chain](audit-chain.md) for the hash/signature details behind the run-dir path.
- [Resource limits audit](../security/resource-limits-audit.md) for byte, timeout, and depth caps on these flows.
