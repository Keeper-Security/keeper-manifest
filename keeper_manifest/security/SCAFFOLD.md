# SCAFFOLD — `keeper_manifest/security/`

## Purpose

Runtime verification helpers: Keeper-published public-key lookup and minisign signature verification. Used by the audit-chain verifier and the signed-output contract enforcement path.

## Files

| File | Role |
|---|---|
| `__init__.py` | Re-exports `KeeperPubkeyError`, `KeeperPubkeyFieldNotFound`, `KeeperRecordNotFound`, `KeeperSessionRequired`, `MinisignVerificationError`, `MinisignVerificationResult`. |
| `keeper_pubkey.py` | Resolves Keeper-managed public keys from a logged-in session; structured exceptions for each failure mode. |
| `minisign.py` | minisign signature verification with constant-time comparison and structured failure result. |

## Where to land new work

| Change | Land here |
|---|---|
| New signature scheme | new `<scheme>.py` module + verifier; mirror in `docs/operations/output-contract-runbook.md`. |
| New pubkey source | extend `keeper_pubkey.py`; gate with a clearly-named env override and add a regression test. |
| New verification error class | add to `__init__.py` exports; document in `docs/security/threat-model.md`. |

## Hard rules

| Rule | Status | Evidence |
|---|---|---|
| Constant-time signature comparison | available | `minisign.py` verification helpers. |
| Structured exceptions per failure mode | available | distinct error classes in `__init__.py`. |
| No raw key material logged | available | redaction tests under `tests/security/`. |

## Sibling pointers

- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Threat model: [`../../docs/security/threat-model.md`](../../docs/security/threat-model.md)
- Signed-output runbook: [`../../docs/operations/output-contract-runbook.md`](../../docs/operations/output-contract-runbook.md)
- Adversarial tests: [`../../tests/security/SCAFFOLD.md`](../../tests/security/SCAFFOLD.md)

## Reasoning notes

This package is the trust boundary between Keeper Manifest and any signed artefact it consumes (audit logs, signed outputs, Keeper-published pubkeys). Behaviour must remain side-effect-free on import and must never accept partial verification.
