# 165 — `dsk.refusal_explain` interpretation

**Tool**: `dsk.refusal_explain` (read-only). **Args**: `manifest_path=<fixture-yaml>`. **Status**: green (both paths).

`refusal_explain` runs a manifest through the refusal pack (currently only `REFUSE.SHARED_CREDENTIAL` — credentials shared with >3 principals). Exercised both:

1. **Failing fixture** (`fixtures-aa-150/over-shared-credential.yaml`, 5 principals on one credential) → returned a single refusal row with `code`, `reason`, and `path: records[0]`. This proves the path is **live and triggerable**, not stub-only.
2. **Default `sample.yaml`** (2 principals per record) → `refusals: []` (clean).

The refusal codes are **manifest-format-bound** — they reason about the YAML the operator declared, not the live Keeper tenant. That's a deliberate plan-before-apply choice: catch the violation in the spec, before any credential ever moves. The `pack: baseline-2026` field (visible in `policy_check`) is the policy bundle version pin — future packs (e.g. `baseline-2027`) can be diff'd against history. The refusal pack is currently thin (one rule); see the design doc for the gap-audit on this.
