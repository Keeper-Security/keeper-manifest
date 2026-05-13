# OUTPUT_CONTRACT v1.2 runbook

Status: minisign accepted; Keeper Manifest strict-mode verifier implemented in 0.1.0
Related design: `docs/security/require-output-signature.md`
Current Keeper Manifest behavior: v1.0/v1.1 run-dirs remain accepted by default

## Purpose

OUTPUT_CONTRACT v1.2 adds a signed trust anchor for keeperCMD run-dir
handoffs. Keeper Manifest must accept it without breaking existing v1.0/v1.1 outputs.

The accepted v1.2 contract shape is a detached minisign signature over
`SHA256SUMS.txt`, stored as `SHA256SUMS.txt.minisig`.

## Non-negotiable guardrails

- Do not make v1.2 mandatory until keeperCMD emits it reliably.
- Do not trust a public key stored inside the run-dir.
- Do not let `--skip-sha256` bypass signature verification in strict mode.
- Do not parse `manifest.csv` before strict signature verification succeeds.
- Do not rewrite old run-dirs automatically.
- Do not edit keeperCMD from the Keeper Manifest signed-output PR.
- Do not add `Co-Authored-By` trailers.

## References

- `docs/security/require-output-signature.md`
- `keeper_manifest/cli/cmd_import_from_keepercmd.py`
- `tests/test_import_from_keepercmd.py`
- `tests/test_red_team_run_dir.py`
- `docs/start/onboarding.md`
- Upstream migration tool's `OUTPUT_CONTRACT.md` after the v1.2 update lands.

## Ownership split

| Side | Responsibility |
|---|---|
| Producer (migration tool) | Emit `SHA256SUMS.txt.minisig`. |
| Producer (migration tool) | Publish signer identity, public key, or verifier policy. |
| Producer (migration tool) | Update `OUTPUT_CONTRACT.md` with v1.2 semantics. |
| Consumer (Keeper Manifest) | Verify signed sidecar when strict mode is enabled. |
| Consumer (Keeper Manifest) | Preserve unsigned v1.0 / v1.1 default compatibility. |
| Consumer (Keeper Manifest) | Add fixtures and CI gates for signed, tampered, and missing cases. |
| Shared | Agree on backend and public-key distribution before enforcement. |

## Target CLI behavior

Implemented Keeper Manifest command:

```bash
keeper-manifest import-from-keepercmd RUN_DIR \
  --require-output-signature \
  --signature-pubkey /path/to/minisign.pub
```

Implemented verifier options:

```bash
--signature-pubkey /path/to/minisign.pub
--signature-pubkey-keeper-record keeper-cmd-fixture-signing-pubkey
```

Minisign was chosen as the v1.2 backend. Sigstore remains a future backend possibility, not part of the v1.2 implementation.

## Compatibility matrix

| Run-dir | Default mode | Strict mode |
|---|---|---|
| v1.0 no signature | continue existing checks | fail before parsing artifacts |
| v1.1 no signature | continue existing checks | fail before parsing artifacts |
| v1.1 with valid signature | existing checks; optional verify later | verify then existing checks |
| v1.2 missing signature | fail if contract declares v1.2 | fail |
| v1.2 invalid signature | fail | fail |
| v1.2 valid signature | verify when key configured; then existing checks | verify then existing checks |

## Verification order

Strict mode must use this order:

1. Resolve `RUN_DIR`.
2. Require `SHA256SUMS.txt`.
3. Require signed sidecar.
4. Resolve trusted verifier config outside the run-dir.
5. Verify signature over exact `SHA256SUMS.txt` bytes.
6. Check `_contract_version`.
7. Verify `manifest.csv.sha256`.
8. Verify `SHA256SUMS.txt` file digests.
9. Verify `audit.log` chain.
10. Parse `manifest.csv`.
11. Read record exports.
12. Build Keeper Manifest manifest.

This prevents attacker-controlled CSV or JSON content from influencing
signature-verification setup.

## Producer / consumer contract

The producer side and the consumer side (Keeper Manifest) agreed on the following before implementation freeze:

- Backend: minisign.
- Exact sidecar filename: `SHA256SUMS.txt.minisig`.
- Signed payload: exact bytes of `SHA256SUMS.txt`.
- Public-key channel: KSM record with filesystem fallback.
- `inventory.json` must be covered by the signed `SHA256SUMS.txt`.
- Signature generation happens after all artifacts and hash files are final.

Expected producer deliverables:

- Migration tool commit emitting the signed sidecar.
- `OUTPUT_CONTRACT.md` v1.2 update.
- At least one signed clean fixture.
- One tampered fixture or tamper instructions.
- Public verifier material suitable for CI.

Expected Keeper Manifest deliverables:

- Strict-mode CLI flags.
- Pure-Python minisign verifier.
- Tests for success and all failure modes.
- README and docs updates.
- CI gate covering strict verification.

## Phased rollout

| Phase | Goal | Exit criteria |
|---|---|---|
| 0 | Choose signature backend | DONE: minisign. |
| 1 | Passive compatibility | Existing v1.0/v1.1 fixtures pass by default. |
| 2 | Strict opt-in | DONE: `--require-output-signature` verifies before parsing and fails missing/bad key cases. |
| 3 | CI enforcement | DONE locally: signed, tampered, missing/malformed, and wrong-key deterministic tests. |
| 4 | Recommendation | README/onboarding docs show copy-paste strict-mode commands. |

## Migration path for existing run-dirs

Default recommendation: leave historical run-dirs alone.

Rationale:

- Old run-dirs are evidence of what existed at the time.
- Retroactive signing proves only that someone signed the directory later.
- Mutating old evidence can confuse incident review.

Options:

| Option | When to use | Notes |
|---|---|---|
| Leave alone | Most historical evidence | Continue default Keeper Manifest checks. |
| Copy and sign | Strict lab replay | Keep original immutable; sign a copy. |
| Re-run keeperCMD | Fresh rehearsal | Best provenance if source tenant is available. |
| Reject old output | Regulated CI | Use strict mode and documented exception process. |

Retroactive signing flow if explicitly chosen:

```bash
cp -a RUN_DIR RUN_DIR.signed-copy
cd RUN_DIR.signed-copy
minisign -Sm SHA256SUMS.txt -s /path/to/signing.key
keeper-manifest import-from-keepercmd . --require-output-signature --signature-pubkey /path/to/pubkey
```

Do not write the signing secret or salt files into the run-dir.

## Required fixtures

Minimum fixture set:

- `signed-valid`: valid v1.2 run-dir and valid signature.
- `signed-tampered-csv`: valid signature over old hash file, modified CSV.
- `signed-tampered-sha`: modified `SHA256SUMS.txt`, stale signature.
- `missing-sig`: v1.2 contract with no sidecar.
- `wrong-key`: sidecar created by an untrusted key.
- `missing-key-config`: valid sidecar, no Keeper Manifest trusted key configured.
- `malformed-sig`: unreadable signature file.
- `unsigned-v1.1`: existing fixture to prove default compatibility.

## CI gate

Add or extend a workflow step:

```bash
python3 -m pytest tests/test_import_from_keepercmd.py -q -k "signature or output_contract"
python3 -m pytest tests/test_red_team_run_dir.py -q
```

Prefer deterministic pure-Python verifier tests for most cases. No external
verifier binary or network-bound verification is required for minisign v1.2.

## Documentation impact

Update these when implementation lands:

- `README.md`: strict-mode quickstart and compatibility note.
- `docs/security/require-output-signature.md`: accepted minisign backend and operator guide.
- `docs/start/onboarding.md`: operator key setup.
- `docs/operations/output-contract-runbook.md`: mark phases complete.
- `docs/operations/testing.md`: signature fixture test command.
- `CHANGELOG.md`: Unreleased security hardening entry.
- Upstream `OUTPUT_CONTRACT.md`: cross-link from Keeper Manifest docs after the producer publishes the v1.2 update.

## Rollback

Strict mode rollback is simple because default compatibility remains:

```bash
unset KEEPER_MANIFEST_REQUIRE_OUTPUT_SIGNATURE
keeper-manifest import-from-keepercmd RUN_DIR
```

If a release accidentally enforces v1.2 by default:

1. Revert the enforcement commit.
2. Keep verifier implementation if it is otherwise correct.
3. Add regression test proving unsigned v1.1 defaults still pass.
4. Publish a changelog note.

## Closeout checklist

- [ ] Backend decision recorded.
- [ ] Keeper Manifest strict-mode implementation merged.
- [ ] Existing v1.1 outputs still pass by default.
- [ ] v1.2 signed fixture passes strict mode.
- [ ] Tampered and wrong-key fixtures fail.
- [ ] CI gate added.
- [ ] README and docs updated.
- [ ] Morning handoff updated.

## See also

- [Require output signature](../security/require-output-signature.md) for the implemented verifier interface.
- [Audit-chain architecture](../architecture/audit-chain.md) for local tamper-evidence semantics.
- [Migration from raw keeperCMD](../integrations/migration-from-raw-keepercmd.md) for current v1.1 run-dir intake.
