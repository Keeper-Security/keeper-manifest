# Multi-context apply envelope findings

Status: mock/plan only. No live Commander proof.

## What shipped

- Schema + model for `keeper-manifest-apply-envelope.v1`.
- CLI `--context` overrides for MSP + vault contexts.
- Plan/diff JSON includes `summary_by_context`.
- Apply outcomes add `details.context`.
- Example manifest at `examples/apply-envelope/msp-vault-envelope.yaml`.

## Known limitations

- Service-mode provider is not supported for the envelope.
- Commander usage requires explicit `--context` overrides per context.
- Sequence is fail-closed (MSP stops before vault on error).

## Evidence

- Mock-only tests: `tests/test_apply_envelope.py`
