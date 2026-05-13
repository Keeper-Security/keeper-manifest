# `--require-output-signature`

Status: ACCEPTED and IMPLEMENTED in v2.20.0.
Owner: Keeper Manifest consumer side.

## Summary

`keeper-manifest import-from-keepercmd` and `keeper-manifest verify` now support a strict opt-in
signature gate:

```bash
keeper-manifest verify RUN_DIR \
  --require-output-signature \
  --signature-pubkey /path/to/keepercmd-output.pub

keeper-manifest import-from-keepercmd RUN_DIR \
  --require-output-signature \
  --signature-pubkey /path/to/keepercmd-output.pub \
  --dry-run
```

When enabled, Keeper Manifest verifies `SHA256SUMS.txt.minisig` before parsing or trusting
keeperCMD output. The default remains unsigned-compatible so existing
OUTPUT_CONTRACT v1.0/v1.1 run-dirs continue to work.

## Contract

- Backend: minisign only for v1.2.
- Sidecar: `SHA256SUMS.txt.minisig`.
- Public-key display identifier: minisign `untrusted comment`.
- Public-key source: `--signature-pubkey FILE` today; `--signature-pubkey-keeper-record UID`
  is present as the KSM path stub and fails closed until record lookup is wired.
- Signed manifest requirement: `inventory.json` must be listed in
  `SHA256SUMS.txt`.

Strict verification order:

1. Verify `SHA256SUMS.txt.minisig` over the exact bytes of `SHA256SUMS.txt`.
2. Verify signed `SHA256SUMS.txt` covers `inventory.json`.
3. Recompute SHA256 for `inventory.json` and compare it to the signed manifest.
4. Parse `inventory.json` and check `_contract_version` / `schema_version`.
5. Continue the normal audit, sidecar, SHA256SUMS, manifest, and records pipeline.

Strict mode never falls back to unsigned verification.

## Implementation Map

- Minisign parser/verifier: `keeper_manifest/security/minisign.py`.
- Import CLI wiring: `keeper_manifest/cli/cmd_import_from_keepercmd.py`.
- Verify CLI wiring: `keeper_manifest/cli/cmd_verify.py`.
- Unit tests: `tests/security/test_minisign_verify.py`.
- CLI tests: `tests/security/test_require_output_signature_cli.py`.

The verifier implements current minisign `ED` prehashed signatures
(`Ed25519(BLAKE2b-512(file bytes))`) and verifies the trusted-comment signature.
Legacy non-prehashed `Ed` signatures are rejected.

## keeperCMD Operator Setup

Generate and protect the signing key on the keeperCMD producer side:

```bash
minisign -G \
  -p /secure/path/keepercmd-output.pub \
  -s /secure/path/keepercmd-output.key
```

Keep the secret key out of git and regular run-dir artifacts. For each v1.2
run-dir, generate `SHA256SUMS.txt` after `inventory.json` and all output
artifacts are finalized, then sign it:

```bash
cd RUN_DIR
minisign -Sm SHA256SUMS.txt \
  -s /secure/path/keepercmd-output.key \
  -x SHA256SUMS.txt.minisig \
  -c "keeperCMD-fixture-signer-2026-Q2"
```

The `-c` value is displayed by Keeper Manifest as the signer identifier. It is not a trust
root by itself; Keeper Manifest still verifies the embedded key id and Ed25519 signatures
against the configured public key.

## Keeper Manifest Operator Verification

Filesystem fallback:

```bash
keeper-manifest verify RUN_DIR \
  --strict \
  --require-output-signature \
  --signature-pubkey /secure/path/keepercmd-output.pub
```

Import dry-run:

```bash
keeper-manifest import-from-keepercmd RUN_DIR \
  --dry-run \
  --require-output-signature \
  --signature-pubkey /secure/path/keepercmd-output.pub
```

KSM distribution path:

```bash
keeper-manifest verify RUN_DIR \
  --require-output-signature \
  --signature-pubkey-keeper-record keeper-cmd-fixture-signing-pubkey
```

In v2.20.0 this flag is a fail-closed stub. Use `--signature-pubkey FILE` until
the Keeper record lookup path is implemented.

## Rotation

1. Generate a new minisign key pair and a new identifier, for example
   `keeperCMD-fixture-signer-2026-Q3`.
2. Update the Keeper Vault public-key record atomically, and distribute the new
   `.pub` file to offline consumers.
3. Sign new run-dirs with the new secret key and identifier.
4. Retain old public keys until all fixtures signed by old keys are purged or no
   longer accepted.
5. Record old/new key identifiers and activation dates in the operator handoff.

Old fixtures remain verifiable only with their corresponding old public key.

## Failure Behavior

Strict mode exits non-zero for missing `SHA256SUMS.txt`, missing
`SHA256SUMS.txt.minisig`, missing public key, unsupported legacy signatures,
wrong public key, tampered content, tampered signature, missing `inventory.json`
coverage, or inventory hash mismatch.

Keeper Manifest reports these as `signature error: <code>: <detail>` before continuing to
normal keeperCMD parsing.
