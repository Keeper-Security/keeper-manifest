# SCAFFOLD — `tests/integration/`

## Purpose

Integration tests that exercise multiple modules together (CLI ↔ provider ↔ shim ↔ signed-output) without touching a live Keeper tenant. Slower than unit tests; faster than `tests/live/`.

## Files

| File | Role |
|---|---|
| `test_e2e_synthetic.py` | End-to-end synthetic flow: import → validate → plan → apply (mock). |
| `test_path_b_d1_real_fixture.py` | Real-shaped legacy migration run-dir fixture exercised through the importer. |
| `test_require_output_signature_e2e.py` | Signed-output contract enforced end-to-end (CLI flag + verifier). |
| `test_shim_invocation.py` | `keeper-migrate` shim discovery + dispatch through `keeper_manifest.shim`. |
| `fixtures/` | Larger fixtures used by the integration tests. |

## Where to land new work

| Change | Land here |
|---|---|
| New end-to-end flow | new `test_e2e_<flow>.py`; one happy path + one failure path. |
| New shim contract test | `test_shim_invocation.py` or sibling. |
| New signed-output scenario | `test_require_output_signature_e2e.py`. |
| New shared fixture | `fixtures/`; small enough to commit, sanitised. |

## Hard rules

| Rule | Status | Evidence |
|---|---|---|
| No live Keeper / no network | available | tests rely on mock provider + on-disk fixtures. |
| Each test self-cleans `tmp_path` | available | pytest `tmp_path` fixture used everywhere. |
| Slow tests (> 2s) marked with `pytest.mark.slow` if added | available | suite filter in `pyproject.toml`. |

## Sibling pointers

- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Live tests: [`../live/SCAFFOLD.md`](../live/SCAFFOLD.md)
- Fixtures: [`../fixtures/SCAFFOLD.md`](../fixtures/SCAFFOLD.md)
- Shim code: [`../../keeper_manifest/shim/SCAFFOLD.md`](../../keeper_manifest/shim/SCAFFOLD.md)

## Reasoning notes

Integration tests are the safety net between unit-level coverage and the (rare, expensive) live tests. Keep them deterministic; flakiness here erodes confidence in the entire suite.
