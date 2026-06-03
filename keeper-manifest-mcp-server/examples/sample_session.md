# Sample Agent Session

This document explains a Keeper Manifest capability, workflow, or maintenance boundary for first-time readers.
## List records

**User:** List all PAM records in my manifest.

**Claude (via keeper-manifest.list_records):**
```json
{
  "records": [
    {"uid": "rec.db.prod", "title": "Production Database Login", "kind": "credential", ...},
    {"uid": "rec.api.deploy", "title": "Deployment API Token", "kind": "credential", ...}
  ],
  "redacted": true
}
```

## Propose rotation

**User:** Propose a rotation for rec.db.prod because it is overdue.

**Claude (via keeper-manifest.propose_rotation):**
Returns a YAML plan + unsigned receipt. No change is applied.
The receipt must be counter-signed by an admin before running `keeper-manifest apply`.

## Policy check

**User:** Does my manifest pass policy?

**Claude (via keeper-manifest.policy_check):**
Returns `"status": "ok"` or a list of refusal violations with codes and reasons.
