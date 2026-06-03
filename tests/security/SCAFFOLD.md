# SCAFFOLD — `tests/security/`

## Purpose

Adversarial / negative-path tests. Each module models an attacker trying to break a specific guarantee (audit-chain tamper, manifest poisoning, legacy migration path traversal, log secret leakage, minisign forgery, signed-output bypass).

## Files

| File | Threat covered |
|---|---|
| `test_adversarial_audit_crypto.py` | Audit-chain tampering (signature forgery, hash-chain breaks). |
| `test_adversarial_adopt.py` | legacy migration path traversal, symlink escapes, malformed checksums. |
| `test_adversarial_manifest.py` | Hostile manifest payloads (deeply nested, oversized, schema bypass). |
| `test_keeper_pubkey.py` | Keeper-published pubkey resolution failure modes. |
| `test_log_redaction.py` | Asserts secrets never leak through structured logs. |
| `test_minisign_adversarial.py` | minisign forgery / mismatched signatures. |
| `test_minisign_verify.py` | Happy-path minisign verification (kept here for proximity). |
| `test_require_output_signature_cli.py` | `--require-output-signature` CLI gate; refuses unsigned outputs. |

## Where to land new work

| Change | Land here |
|---|---|
| New attack vector | new `test_adversarial_<vector>.py`; one happy-path counterpart in the relevant unit test file. |
| New leak class | `test_log_redaction.py`; add a regex-based assertion. |
| New signed-artifact gate | matching `test_require_output_signature_*.py` or sibling. |

## Hard rules

| Rule | Status | Evidence |
|---|---|---|
| All tests offline; no Keeper, no network | available | tests use on-disk fixtures and in-process modules. |
| Each test asserts a specific failure mode (no broad `pytest.raises(Exception)`) | available | tests assert exception type + message fragment. |
| Crypto tests use deterministic key material | available | fixtures in `tests/fixtures/`. |

## Sibling pointers

- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Threat model: [`../../docs/security/threat-model.md`](../../docs/security/threat-model.md)
- Security code: [`../../keeper_manifest/security/SCAFFOLD.md`](../../keeper_manifest/security/SCAFFOLD.md)
- Audit-chain code: [`../../keeper_manifest/cli/audit_chain.py`](../../keeper_manifest/cli/audit_chain.py)

## Reasoning notes

Security tests are first-class regression tests. A failure here means a guarantee in `docs/security/threat-model.md` no longer holds; do not skip or `xfail` without an accompanying ADR.
