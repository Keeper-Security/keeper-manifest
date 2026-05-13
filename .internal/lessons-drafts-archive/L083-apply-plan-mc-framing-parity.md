# L083 — `apply_*_plan` MC-Framing Parity: Caller Must Pass Manifest

## Context

ZZ2 Phase 2.4 (role-attach apply, evidence 252) halted when
`apply_enterprise_plan` ran `EnterpriseUserCommand` with MSP-parent params
on a `target_mc`-scoped manifest. The plan path had already used
`discover_enterprise_for_target_mc` (Phase F), so the plan was correct.
The apply path's inner `_active_params()` was correct — it correctly prefers
`mc_params` when `_with_mc_context` had been entered. But the CLI dispatch
was calling `provider.apply_enterprise_plan(plan_obj, dry_run=dry_run)`
WITHOUT passing `manifest=bundle.enterprise`, so `target_mc` was never read
and `_with_mc_context` was never entered.

This is the 5th onion layer of the G4 teardown / ZZ2 apply sequence
(evidence 49 → 55 → 63 → 70 → 252). The fix (commit `cfc31b8`, swept by
Sibling-D Y₃.1 — L076 incident #4) added `manifest=bundle.enterprise` to
both CLI apply call sites, mirroring the D.4 pattern from `apply_ksm_plan`.

## Trap

When a new `target_mc` keyword is added to a provider mixin's
`apply_*_plan` signature, the developer wires:
1. The mixin's internal `_with_mc_context` wrap ✅
2. The `_active_params()` preference logic ✅
3. Unit tests for the mixin ✅

...but forgets:
4. The CLI dispatch in `cli/main.py` which calls the mixin method ❌

The method signature gains `manifest: XManifestV1 | None = None` with
`None` as default, so no existing callers break. The `None` default means
the silent failure mode is: `target_mc` is ignored, the apply runs at
MSP-parent scope, and no error is raised. The apply "succeeds" (exit 0)
but operates in the wrong tenant scope.

This is a harder-to-detect variant of L082 (CLI / in-process shim
divergence): not "the branch is missing" but "the branch is present but
calling the method without a required keyword."

## Lesson

**When a provider `apply_*_plan` method gains a `manifest` keyword for
`target_mc` routing, update BOTH the in-process runner AND the CLI dispatch
call site to pass `manifest=bundle.X` in the SAME commit. The keyword default
(`None`) must not be relied on to suppress the gap silently.**

Concrete checklist for `target_mc` wiring:

```
□ Provider mixin apply_*_plan: add `manifest: XManifest | None = None` param
□ Provider mixin: wrap Commander calls in _with_mc_context when manifest.target_mc is set
□ _active_params(): prefer mc_params when inside _with_mc_context context
□ In-process runner: pass manifest=bundle.X at the dispatch call site
□ CLI (cli/main.py): ALSO pass manifest=bundle.X at BOTH apply call sites
   (there are typically 2: the dry_run=True path + the dry_run=False path)
□ TDD test: one test that exercises apply_*_plan with manifest.target_mc set
   AND one test that verifies the CLI dispatch passes manifest to the provider
   (mock-based, not live-tenant)
```

The CLI parity check follows directly from L082: every `apply_*_plan`
signature change that adds a positional-or-keyword argument needs a
corresponding update at the CLI call site — the `None` default is a
safety net, not an excuse to skip the update.

## Mechanism

Commander's enterprise mixin uses a two-layer param model:
- **Outer layer**: `apply_enterprise_plan(plan, manifest, dry_run)` reads
  `manifest.target_mc` and, if set, enters `_with_mc_context` to swap
  `params` for `mc_params` (per-MC session).
- **Inner layer**: `_apply_enterprise_plan_inner(plan, params, dry_run)`
  is called inside the `_with_mc_context` block. Its `_active_params()`
  helper returns `mc_params` if available, else `params`.

When `manifest=None` is passed (or `manifest` is omitted):
- `manifest.target_mc` is never read
- `_with_mc_context` is never entered
- `mc_params` is never set
- `_active_params()` returns the outer `params` (MSP-parent session)
- `EnterpriseUserCommand` runs against the MSP-parent tenant

No exception is raised. The MSP-parent session may or may not have the user
(if the user IS in the MSP-parent view, the wrong operation succeeds; if not,
it silently skips). This is the failure mode that halted ZZ2 Phase 2.4.

## Examples

1. **ZZ2 Phase 2.4 halt** (evidence 252): `apply_enterprise_plan` called
   without `manifest=bundle.enterprise`. Role-attach ran at MSP-parent scope.
   Users were found (they ARE in MSP-parent scope as invited), but the role
   assignment failed because the role UIDs resolved in the wrong enterprise
   context. Fix: commit `cfc31b8` added `manifest=bundle.enterprise` to both
   CLI call sites.

2. **`apply_ksm_plan` D.4 pattern** (commit `de25bf8`): D.4 added
   `manifest=bundle.ksm` to BOTH CLI call sites (lines ~1935 and ~2274) as
   an explicit parity fix. L083's fix mirrors this pattern for enterprise.

3. **`apply_msp_target_admin_bootstrap_plan`** (ZZ G4 Phase 1): already
   passes the full manifest object through the CLI dispatch. This is the
   reference pattern — it works because the CLI branch was written when
   `target_mc` was already part of the design.

## Tripwire / Test

Template test for CLI-to-mixin manifest passthrough (applies to all `apply_*_plan`
methods that accept a `manifest` keyword):

```python
def test_cli_apply_passes_manifest_to_enterprise_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CLI apply must pass manifest=bundle.enterprise to apply_enterprise_plan.

    Regression guard for L083: if manifest is omitted, target_mc is silently
    ignored and apply runs at wrong scope with no error.
    """
    from click.testing import CliRunner
    from keeper_manifest.cli.main import cli

    received_manifest = {}

    def fake_apply(plan_obj, *, manifest=None, dry_run=False):
        received_manifest["value"] = manifest
        return []

    monkeypatch.setattr(
        "keeper_manifest.providers.commander_cli.CommanderCliProvider.apply_enterprise_plan",
        fake_apply,
    )
    # ... write a minimal manifest to tmp_path ...
    runner = CliRunner()
    result = runner.invoke(cli, ["apply", str(tmp_path / "manifest.yaml")])
    assert result.exit_code == 0
    assert received_manifest.get("value") is not None, (
        "CLI apply did not pass manifest= to apply_enterprise_plan. "
        "L083 regression: target_mc would be silently ignored."
    )
```

## Cross-refs

- Evidence: 252 (ZZ2 Phase 2.4 halt — L083 root cause), L083-sibling-audit-2026-05-14.md
- Commit: `cfc31b8` (L083 fix, swept by Sibling-D Y₃.1 — L076 incident #4)
- Commit: `de25bf8` (D.4 — `apply_ksm_plan` manifest kw parity — the reference pattern)
- Related lessons: L082 (CLI/in-process shim divergence — "branch missing"; L083 is
  "branch present but keyword missing"), L073 (onion-layer halts — L083 was onion layer 5),
  L076 (stage-bleed — cfc31b8 was incident #4; the L076 tripwire correctly fired)

## Codification status

[DRAFT — Sibling-T 2026-05-14] → [REVIEW — Parent] → [CODIFIED]
