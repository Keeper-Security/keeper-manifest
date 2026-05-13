# L082 — CLI / In-Process Shim Divergence

## Context

ZZ's G4 demo recovery (Phase B) halted at Step B2 when the CLI `apply`
dispatch for `msp-target-admin-bootstrap.v1` failed silently — the
`admin_bootstrap` branch was absent from `cli/main.py`'s apply routing even
though it existed in the in-process shim. Parent confirmed the bug in evidence
228-230b: the apply dispatch for `admin_bootstrap` was wired in the in-process
shim but NOT in the CLI click entrypoint. ZZ2 (commit `9df6024`) added the
missing `elif bundle.admin_bootstrap` branch to the CLI at lines 1841-2164.

This is the canonical instance of the "CLI / in-process shim divergence"
anti-pattern — a new family or verb is wired in one execution path but not
the other.

## Trap

The system has TWO code paths that both handle the `apply` verb:
1. **CLI (click)**: `cli/main.py` → `if bundle.X: provider.apply_X_plan(...)` branches
2. **In-process shim**: `keeper_manifest.core.runner` or equivalent → same dispatch
   logic but expressed as Python API calls, used by tests + programmatic callers

When a new family is added:
- The developer wires the provider mixin (`apply_X_plan` method)
- The developer wires the diff engine (`compute_X_diff`)
- The developer writes tests using the in-process shim (which they update)
- **The developer forgets to add the `elif bundle.X` branch to `cli/main.py`**

The CLI test suite often cannot catch this because:
- Most family apply tests use the in-process shim directly (faster, avoids CLI startup)
- Integration tests that go through the CLI are harder to write and less common
- The missing branch is not a syntax error or import error — it's a silent no-op
  (the `apply` verb returns 0 without calling the provider for that family)

## Lesson

**Every new family's provider that ships `apply_X_plan` MUST have a
corresponding `elif bundle.X:` branch in BOTH `cli/main.py` AND any
in-process runner. Wire both paths in the SAME commit. Use a companion
CLI integration test (not just an in-process test) to gate the dispatch.**

Concrete checklist for new family wiring:
```
□ Provider mixin: apply_X_plan method
□ Diff engine: compute_X_diff
□ In-process runner: dispatch branch (bundle.X → apply_X_plan)
□ CLI (cli/main.py): elif bundle.X branch (mirroring the in-process branch)
□ TDD test: at least one test that goes through the CLI apply path
  (subprocess or click.testing.CliRunner) — NOT the in-process shim
```

The CLI integration test is the tripwire. It fails immediately when the
`elif` branch is missing, rather than waiting for a live operator to hit it.

## Mechanism

The CLI and the in-process runner share the provider API but diverge at the
dispatch layer: the CLI has an explicit `if/elif bundle.X` routing tree, while
the in-process runner may use a dict-dispatch or attribute inspection approach.
A family that is correctly wired in provider + shim but missing from the CLI
routing tree will:
1. Pass ALL unit tests (they use the shim)
2. Pass ALL `pytest -k apply` tests that mock the provider
3. Silently fail when an operator runs `keeper-manifest apply <manifest>` from
   the CLI — the command exits 0 with no output (or an unexpected NOOP)

This category of bug is uniquely hard to catch because it produces a silent 0
exit, not an exception. The operator assumes the apply succeeded.

## Examples

1. **ZZ Phase B halt** (evidence 228-230, ZZ Phase B Step B2): `keeper-manifest
   apply demo/msp-lab/manifests/01-mc-admin-bootstraps/*.yaml` exited 0 without
   applying any bootstrap rows. No error. The `elif bundle.admin_bootstrap` branch
   was missing from `cli/main.py`. ZZ2 (`9df6024`) added the missing branch with
   5 TDD regression tests.

2. **Generalized risk**: Any new family added in Wave 2 / Wave 3 (governance façade,
   MCP schema families) that ships a provider mixin MUST be checked against the CLI
   routing tree before marking the family as "wired."

3. **Mitigation already in tree** (post-ZZ2): The 5 regression tests added by ZZ2
   use `click.testing.CliRunner` (or subprocess) to verify the CLI dispatch reaches
   the provider. This is the correct pattern.

## Tripwire / Test

Template CLI integration test for any new family:

```python
from click.testing import CliRunner
from keeper_manifest.cli.main import cli

def test_cli_apply_dispatches_my_family(tmp_path: Path, ...) -> None:
    """Regression guard: cli apply must route bundle.my_family to provider.apply_my_family_plan."""
    manifest = tmp_path / "test.yaml"
    manifest.write_text("schema: my-family.v1\n...")
    runner = CliRunner()
    with patch.object(provider, "apply_my_family_plan", return_value=[]) as mock_apply:
        result = runner.invoke(cli, ["apply", str(manifest)])
    assert result.exit_code == 0
    mock_apply.assert_called_once()  # fails if elif branch is missing
```

This test directly guards the `elif bundle.my_family` line. If the branch is
absent, `mock_apply.assert_called_once()` fails with "Expected call not made."

## Cross-refs

- Commits: `9df6024` (ZZ2 — CLI shim parity fix), `79a093d` (ZZ Phase B halt evidence)
- Evidence: 228-230b (ZZ2 regression + fix; parent dispatch)
- Related lessons: L073 (onion-layer halts — ZZ Phase B was another onion layer;
  the warmup fix and scope fix were correct but the CLI dispatch was still missing),
  L079 (hack vs proper fix — ZZ2 is the proper fix for the silent no-op)
- Handoff doc §5.T — lesson candidate L082 surfaced by parent at 16:40 UK

## Codification status

[DRAFT — Sibling-T 2026-05-14] → [REVIEW — Parent] → [CODIFIED]
