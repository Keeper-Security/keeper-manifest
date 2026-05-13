# Minisign Integration Flow

Status: implemented on the Keeper Manifest verifier side, pending keeperCMD signed-output emission.

Audience:

- keeperCMD operators who create migration run directories.
- Keeper Manifest operators who verify and import those run directories.
- Reviewers checking the OUTPUT_CONTRACT v1.2 trust-anchor path.
- Agents coordinating cross-repo work without promoting strict mode by default.

Scope:

- Signing `SHA256SUMS.txt` with minisign.
- Verifying `SHA256SUMS.txt.minisig` in Keeper Manifest strict mode.
- Anchoring `inventory.json` before `_contract_version` is trusted.
- Preserving unsigned v1.0 and v1.1 default compatibility.

Out of scope:

- Keeper-side secret-key storage internals.
- keeperCMD implementation details.
- Sigstore support.
- Requiring signatures by default.
- Publishing a release.

## Flow Diagram

```mermaid
flowchart LR
  subgraph Producer["keeperCMD producer side"]
    A["Run migration or rehearsal"]
    B["Finalize artifacts"]
    C["Write inventory.json"]
    D["Write manifest.csv and records_export/"]
    E["Write audit.log"]
    F["Generate SHA256SUMS.txt"]
    G["Sign SHA256SUMS.txt with minisign secret key"]
    H["Emit SHA256SUMS.txt.minisig"]
  end

  subgraph Handoff["operator handoff"]
    I["Transfer run-dir"]
    J["Distribute trusted public key"]
    K["Record signer identifier"]
  end

  subgraph Consumer["Keeper Manifest consumer side"]
    L["Resolve trusted public key"]
    M["Verify SHA256SUMS.txt.minisig"]
    N["Check SHA256SUMS covers inventory.json"]
    O["Hash inventory.json"]
    P["Parse _contract_version"]
    Q["Run normal SHA, audit, sidecar, manifest checks"]
    R["Dry-run import or verify"]
  end

  subgraph Decision["operator decision"]
    S{"Strict verification passed?"}
    T["Proceed with review or dry-run output"]
    U["Stop and investigate provenance"]
  end

  A --> B --> C --> D --> E --> F --> G --> H
  H --> I
  J --> L
  K --> L
  I --> M
  L --> M --> N --> O --> P --> Q --> R --> S
  S -->|yes| T
  S -->|no| U
```

## Trust Model

Keeper Manifest treats every run-dir as untrusted until verification succeeds.

`SHA256SUMS.txt` proves file integrity only if the checksum file itself is
trusted.

`SHA256SUMS.txt.minisig` adds the external trust anchor.

The public key must come from outside the run-dir.

The signing secret must never be copied into the run-dir.

The minisign untrusted comment is displayed for operator context.

The minisign untrusted comment is not the root of trust.

The embedded signature key ID must match the trusted public key ID.

The Ed25519 signature must verify over the exact bytes of `SHA256SUMS.txt`.

The trusted-comment signature must also verify.

`inventory.json` must be listed in the signed checksum manifest.

Keeper Manifest hashes `inventory.json` before it trusts `_contract_version`.

Strict mode never falls back to unsigned verification.

Default mode keeps existing unsigned v1.0 and v1.1 run-dirs usable.

## Artifact Contract

Minimum signed-output files:

- `inventory.json`
- `manifest.csv`
- `records_import.json`
- `audit.log`
- `manifest.csv.sha256`
- `SHA256SUMS.txt`
- `SHA256SUMS.txt.minisig`

Recommended record export directory:

- `records_export/`

Deprecated compatibility directory:

- `records-export/`

`SHA256SUMS.txt` must include `inventory.json`.

`SHA256SUMS.txt` should include every artifact that Keeper Manifest may parse.

`SHA256SUMS.txt.minisig` must be generated after artifacts are final.

Operators should not edit files after the signature is created.

If a file must change, regenerate `SHA256SUMS.txt` and re-sign it.

## keeperCMD Operator Playbook

Generate a minisign signing key on the producer side.

Use a machine and account intended for fixture production.

Keep the secret key outside the run-dir.

Protect the secret key with normal keeperCMD operator controls.

Prefer a dedicated key for keeperCMD migration outputs.

Do not reuse a personal signing key.

Do not commit the secret key.

Do not upload the secret key as a CI artifact.

Do not store the secret key in any source repository.

Do not store the secret key in Keeper Manifest docs or fixtures.

Record the public key identifier in the operator handoff.

Example key-generation shape:

```bash
minisign -G \
  -p /secure/path/keepercmd-output.pub \
  -s /secure/path/keepercmd-output.key
```

Finalize the keeperCMD run-dir first.

Generate `SHA256SUMS.txt` only after all signed files exist.

Then sign the checksum file:

```bash
cd RUN_DIR
minisign -Sm SHA256SUMS.txt \
  -s /secure/path/keepercmd-output.key \
  -x SHA256SUMS.txt.minisig \
  -c "keeperCMD-fixture-signer-2026-Q2"
```

The `-c` value should identify the key generation or rotation window.

Use a stable naming convention such as `keeperCMD-fixture-signer-YYYY-QN`.

Keep the signing procedure in keeperCMD documentation.

This Keeper Manifest document describes only the consumer-facing integration contract.

Before handoff, verify that the run-dir contains both files:

```bash
test -s SHA256SUMS.txt
test -s SHA256SUMS.txt.minisig
```

Before handoff, verify that the public key file is available to the Keeper Manifest side.

Before handoff, record whether the key came from KSM or a file distribution.

If a signing key is rotated, keep the old public key until old signed run-dirs
are no longer accepted.

## Keeper Manifest Operator Playbook

Use strict mode when provenance matters.

Run verification before import:

```bash
keeper-manifest verify RUN_DIR \
  --strict \
  --require-output-signature \
  --signature-pubkey /secure/path/keepercmd-output.pub
```

Run import dry-run with the same key:

```bash
keeper-manifest import-from-keepercmd RUN_DIR \
  --dry-run \
  --require-output-signature \
  --signature-pubkey /secure/path/keepercmd-output.pub
```

Use `--signature-pubkey FILE` for local and air-gapped verification.

Use `--signature-pubkey-keeper-record UID` when the KSM public-key lookup path is
available.

In v2.20.0, the Keeper record flag exists as a fail-closed stub.

Until that lookup is wired, use the filesystem public-key flag.

Keep public-key files read-only where possible.

Treat public-key replacement as a security event.

Review the displayed signer identifier.

Confirm the identifier matches the expected rotation window.

Do not treat the identifier as sufficient proof without a trusted public key.

Keep the public key outside `RUN_DIR`.

Do not accept public keys bundled inside the migration output.

If strict verification fails, stop before parsing import output as trusted.

## Verification Order

Keeper Manifest strict mode follows this order:

1. Resolve `RUN_DIR`.
2. Read the trusted public key from outside `RUN_DIR`.
3. Read `SHA256SUMS.txt`.
4. Read `SHA256SUMS.txt.minisig`.
5. Verify the minisign signature over exact checksum-file bytes.
6. Verify the trusted-comment signature.
7. Require `inventory.json` in the signed checksum manifest.
8. Hash `inventory.json`.
9. Compare the hash to the signed manifest entry.
10. Parse `inventory.json`.
11. Validate `_contract_version` and `schema_version`.
12. Continue normal `manifest.csv.sha256` verification.
13. Continue normal `SHA256SUMS.txt` artifact verification.
14. Continue normal `audit.log` chain verification.
15. Parse `manifest.csv`.
16. Read `records_export/`.
17. Build the Keeper Manifest manifest or verification result.

This order prevents a tampered `inventory.json` from downgrading the contract
version before integrity is checked.

This order also keeps malformed CSV or record JSON from influencing signer
selection.

## Failure Modes

| Failure | Keeper Manifest behavior | Operator response |
|---|---|---|
| `SHA256SUMS.txt` missing | Strict mode exits with `missing_sha256sums`. | Ask producer for a complete run-dir. |
| `SHA256SUMS.txt.minisig` missing | Strict mode exits with `missing_signature`. | Ask producer to sign the checksum file. |
| Public key flag missing | CLI exits before verification. | Pass `--signature-pubkey FILE` or approved KSM record flag. |
| Public key unreadable | CLI exits with a public-key read error. | Fix local path, permissions, or distribution. |
| KSM unreachable | Keeper record lookup fails closed. | Use filesystem fallback or retry after KSM recovery. |
| KSM record wrong | Verification fails or key ID mismatches. | Confirm record UID and key rotation state. |
| Signature invalid | Verification exits with `signature_failed`. | Treat run-dir as tampered or mismatched. |
| Trusted comment invalid | Verification exits with `comment_signature_failed`. | Treat sidecar as malformed or tampered. |
| Signature algorithm unsupported | Verification exits with `unsupported_signature`. | Re-sign with current minisign `ED` format. |
| Public-key algorithm unsupported | Verification exits with `unsupported_public_key`. | Use a current minisign Ed25519 public key. |
| Signature key ID mismatch | Verification exits with `key_id_mismatch`. | Check that sidecar and public key belong together. |
| Invalid Base64 | Verification exits with `malformed_signature`. | Regenerate or re-transfer the sidecar/key. |
| Extra sidecar payload | Verification exits with `malformed_signature`. | Remove non-canonical sidecar data and re-sign. |
| `inventory.json` not in manifest | Strict mode exits before parsing inventory. | Regenerate `SHA256SUMS.txt` with inventory included. |
| `inventory.json` hash mismatch | Strict mode exits before parsing inventory. | Treat inventory as tampered or stale. |
| Network failure after verification | Normal Keeper Manifest offline checks can still run. | Defer live operations until dependencies recover. |

## Rollback

Strict mode is opt-in.

To disable strict mode for an unsigned historical run-dir, omit the strict flag:

```bash
keeper-manifest verify RUN_DIR --strict
keeper-manifest import-from-keepercmd RUN_DIR --dry-run
```

To rollback a CI job, remove:

```bash
--require-output-signature
--signature-pubkey /secure/path/keepercmd-output.pub
```

Do not delete the verifier implementation during an incident unless it is the
confirmed source of failure.

Prefer disabling strict mode at the orchestration layer first.

Keep `SHA256SUMS.txt` verification enabled unless the failure is specifically in
checksum generation.

Record every strict-mode rollback in the operator handoff.

Include the run-dir path, signer identifier, public key source, and error code.

If a bad public key was distributed, replace the key and rerun strict
verification.

If a signing secret is suspected compromised, rotate the key and stop accepting
fixtures signed by the old key after the incident window.

## Validation Checklist

- `SHA256SUMS.txt.minisig` exists.
- Public key comes from outside the run-dir.
- Public key identifier matches the expected rotation window.
- `keeper-manifest verify --strict --require-output-signature` passes.
- `inventory.json` is covered by `SHA256SUMS.txt`.
- `_contract_version` is parsed only after hash verification.
- `manifest.csv.sha256` verification still runs.
- `audit.log` verification still runs unless explicitly skipped for a test.
- Import dry-run result is reviewed before any live operation.
- Any rollback is documented.

## Related Documents

- [Require output signature](./require-output-signature.md)
- [OUTPUT_CONTRACT v1.2 runbook](../operations/output-contract-runbook.md)
- [Threat model](threat-model.md)
- [Audit chain architecture](../architecture/audit-chain.md)
