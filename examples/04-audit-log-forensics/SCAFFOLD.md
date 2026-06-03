# SCAFFOLD — `examples/04-audit-log-forensics/`

## Purpose

Walkthrough #4: use `keeper-manifest audit explain` to detect tampering in a legacy migration audit chain. Demonstrates the `signature mismatch` -> downstream `prev_hash mismatch` propagation and the on-call preservation flow.

## Files

| File | Role |
|---|---|
| `README.md` | Step-by-step walkthrough (5–10 min). |
| `fixtures/corrupt-audit.log` | Three audit events; line 2 mutated post-signing. Exit code: 5. |

## Run it

```bash
keeper-manifest audit explain examples/04-audit-log-forensics/fixtures/corrupt-audit.log --summary
```

Expected: exit 5, line 2 `FAIL signature mismatch`, line 3 downstream `prev_hash mismatch`.

## Where to land new work

| Change | Land here |
|---|---|
| New tampering scenario | new `fixtures/<scenario>.log`; one section in `README.md`. |
| New audit-explain output | document in `README.md`; mirror in `keeper_manifest/cli/cmd_audit.py` + `keeper_manifest/cli/audit_chain.py`. |

## Sibling pointers

- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Previous: [`../03-rehearse-vs-apply/SCAFFOLD.md`](../03-rehearse-vs-apply/SCAFFOLD.md)
- Next: [`../05-mcp-server-local-dev/SCAFFOLD.md`](../05-mcp-server-local-dev/SCAFFOLD.md)
- CLI command: [`../../keeper_manifest/cli/cmd_audit.py`](../../keeper_manifest/cli/cmd_audit.py), [`../../keeper_manifest/cli/audit_chain.py`](../../keeper_manifest/cli/audit_chain.py)
- Audit chain reference: [`../../docs/architecture/audit-chain.md`](../../docs/architecture/audit-chain.md)
- Incident runbook: [`../../docs/operations/runbooks/02-incident-suspect-marker.md`](../../docs/operations/runbooks/02-incident-suspect-marker.md)

## Reasoning notes

The fixture deliberately mutates a middle entry so both signature and downstream-hash failure modes appear in one run. Keep the fixture small; full-scale tampering corpora belong in `tests/security/`.
