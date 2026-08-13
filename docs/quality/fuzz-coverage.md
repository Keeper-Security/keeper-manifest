# Fuzz Coverage

Property-based and parameterized parser fuzz lives in
`tests/properties/test_manifest_parsing.py`.

## Current properties

| Surface | Coverage |
|---|---|
| `manifest.csv` | Well-formed rows, comment/blank preambles, extra columns, edge characters including quotes/newlines/unicode, BOM header smoke. |
| `audit.log` | Valid SHA256 JSONL chains, blank lines, nested summary payloads, malformed/truncated JSON, mixed-encoding bytes. |
| `keeper-vault.v1` | Record/shared-folder round trips, mixed manifests, custom fields, typed fields, unknown top-level fields fail closed, type mismatches fail closed. |
| Manifest parser | JSON/YAML depth cap failure path via `KEEPER_MANIFEST_MAX_PARSE_DEPTH`. |
| Commander config parser | Malformed JSON, BOM-prefixed JSON, and comment-prefixed JSON fail closed. |

## Remaining gaps

- No AFL/libFuzzer-style native fuzz harness exists.
- YAML parser alias/anchor expansion is constrained by byte/depth limits but is
  not fuzzed independently.
- Commander binary output fuzzing still depends on synthetic subprocess mocks.

## See also

- [Testing](../operations/testing.md) for the broader validation matrix.
- [Coverage gap analysis](coverage-gap-analysis.md) for current high-value test targets.
- [Resource limits audit](../security/resource-limits-audit.md) for byte/depth caps that constrain parser fuzzing.
