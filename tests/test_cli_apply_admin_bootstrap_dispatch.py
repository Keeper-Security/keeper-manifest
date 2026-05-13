"""ZZ2 Phase 1 — CLI / in-process shim apply-dispatch parity for ``msp-target-admin-bootstrap.v1``.

These tests guard against the divergence ZZ surfaced in evidence 227:
the click ``apply`` command's ``if/elif bundle.X`` chain was missing the
``elif bundle.admin_bootstrap is not None:`` branch that the in-process
shim (``_run_apply_command_body``) had. The click CLI fell through to
``provider.apply_plan`` (PAM-project generic path) which raised a
``CapabilityError`` deep in ``_apply_rotation_settings``.

The four tests below assert:

1. Click apply dispatches an ``msp-target-admin-bootstrap.v1`` manifest
   to ``provider.apply_msp_target_admin_bootstrap_plan`` (NOT
   ``provider.apply_plan``).
2. A provider that lacks the family-specific method gets a
   ``CapabilityError`` with the documented ``next_action`` wording.
3. ``--dry-run`` is honoured (no apply method invoked).
4. Click apply and ``_apply_manifest_with_context`` (in-process shim)
   reach the same provider method for the same bundle. This is the
   "two parallel dispatchers stay in sync" invariant.

See ``demo/msp-lab/evidence/228-zz2-audit-cli-shim-divergence-2026-05-14.md``
for the audit + design + L082 lesson-candidate write-up.
"""

from __future__ import annotations

import importlib
import textwrap
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner, Result

from keeper_manifest.cli import main as cli_main_cmd
from keeper_manifest.cli.main import (
    EXIT_CAPABILITY,
    EXIT_CHANGES,
    EXIT_OK,
    ApplyOptions,
    _apply_manifest,
)
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.models_msp_target_admin_bootstrap import (
    MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
)
from keeper_manifest.providers import MockProvider

cli_main_module = importlib.import_module("keeper_manifest.cli.main")


# ---------------------------------------------------------------------------
# Test fixtures and helpers
# ---------------------------------------------------------------------------


def _admin_bootstrap_yaml(tmp_path: Path) -> Path:
    """A minimal valid ``msp-target-admin-bootstrap.v1`` manifest on disk."""
    body = textwrap.dedent(
        f"""\
        schema: {MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY}
        target_mc: 329108
        admin_bootstraps:
          - uid_ref: cli-apply-test-admin
            email: admin+cli-apply-test@example.invalid
            name: CLI Apply Test Admin
        """
    )
    path = tmp_path / "admin-bootstrap.yaml"
    path.write_text(body, encoding="utf-8")
    return path


class _DispatchSpyMockProvider(MockProvider):
    """A MockProvider that records which apply methods got called.

    We deliberately subclass MockProvider (rather than mocking with
    MagicMock) so the click ``apply`` body sees real ``hasattr`` results
    and the real diff/discover plumbing is unchanged. Only the two
    apply entry points are tracked.
    """

    def __init__(self, manifest_name: str) -> None:
        super().__init__(manifest_name)
        self.apply_plan_calls: int = 0
        self.apply_admin_bootstrap_calls: int = 0
        self.apply_admin_bootstrap_args: list[tuple[Any, Any, bool]] = []

    def apply_plan(
        self, plan: Any, *, dry_run: bool = False, **kwargs: Any
    ) -> list[ApplyOutcome]:
        self.apply_plan_calls += 1
        return super().apply_plan(plan, dry_run=dry_run, **kwargs)

    def apply_msp_target_admin_bootstrap_plan(  # type: ignore[override]
        self,
        plan: Any,
        manifest: Any,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        self.apply_admin_bootstrap_calls += 1
        self.apply_admin_bootstrap_args.append((plan, manifest, dry_run))
        return super().apply_msp_target_admin_bootstrap_plan(
            plan, manifest, dry_run=dry_run
        )


class _ProviderWithoutAdminBootstrapApply(MockProvider):
    """A MockProvider with the family-specific apply method removed.

    The click apply elif's `hasattr(provider, "apply_msp_target_admin_bootstrap_plan")`
    guard MUST raise ``CapabilityError`` rather than fall through to
    ``provider.apply_plan``. This guards against silent regressions of the
    capability-error contract.
    """

    def __getattribute__(self, name: str) -> Any:
        if name == "apply_msp_target_admin_bootstrap_plan":
            raise AttributeError(name)
        return super().__getattribute__(name)


def _run_cli(args: list[str]) -> Result:
    return CliRunner().invoke(cli_main_cmd, args, catch_exceptions=False)


# ---------------------------------------------------------------------------
# Test 1 — click apply dispatches to the correct provider method
# ---------------------------------------------------------------------------


def test_cli_apply_dispatches_admin_bootstrap_to_correct_provider_method(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Click ``apply`` MUST invoke ``apply_msp_target_admin_bootstrap_plan``, not ``apply_plan``."""
    manifest_path = _admin_bootstrap_yaml(tmp_path)
    spy = _DispatchSpyMockProvider(MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY)
    monkeypatch.setattr(cli_main_module, "MockProvider", lambda manifest_name: spy)

    result = _run_cli(
        [
            "--provider",
            "mock",
            "apply",
            str(manifest_path),
            "--auto-approve",
        ],
    )

    assert result.exit_code == EXIT_OK, (
        f"exit={result.exit_code}; stdout={result.output!r}; "
        f"apply_plan_calls={spy.apply_plan_calls}; "
        f"apply_admin_bootstrap_calls={spy.apply_admin_bootstrap_calls}"
    )
    assert spy.apply_admin_bootstrap_calls == 1, (
        f"expected 1 call to apply_msp_target_admin_bootstrap_plan, got "
        f"{spy.apply_admin_bootstrap_calls}"
    )
    assert spy.apply_plan_calls == 0, (
        f"apply_plan must NOT be called for admin_bootstrap manifests; got "
        f"{spy.apply_plan_calls} call(s) — falls back to PAM-project path "
        f"(ZZ evidence 225 / 227 regression)"
    )

    captured_plan, captured_manifest, captured_dry_run = spy.apply_admin_bootstrap_args[0]
    assert captured_dry_run is False, "dry_run=False expected when --auto-approve set"
    assert captured_manifest is not None, "bundle.admin_bootstrap must be threaded through"
    assert captured_plan is not None


# ---------------------------------------------------------------------------
# Test 2 — CapabilityError when provider lacks the family method
# ---------------------------------------------------------------------------


def test_cli_apply_admin_bootstrap_capability_error_when_provider_lacks_method(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Provider lacking ``apply_msp_target_admin_bootstrap_plan`` MUST surface ``CapabilityError``.

    The error wording is the contract documented in ZZ evidence 227's
    Option 1 fix sketch and in the in-process shim (lines 2297-2311).
    """
    manifest_path = _admin_bootstrap_yaml(tmp_path)
    provider_without = _ProviderWithoutAdminBootstrapApply(MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY)
    monkeypatch.setattr(
        cli_main_module, "MockProvider", lambda manifest_name: provider_without
    )

    result = _run_cli(
        [
            "--provider",
            "mock",
            "apply",
            str(manifest_path),
            "--auto-approve",
        ],
    )

    assert result.exit_code == EXIT_CAPABILITY, (
        f"expected EXIT_CAPABILITY (5); got exit={result.exit_code}; "
        f"output={result.output!r}"
    )
    combined = result.output
    assert MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY in combined, (
        f"capability error must mention family name "
        f"{MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY!r}; got {combined!r}"
    )
    assert "apply support" in combined, (
        f"capability error must reference 'apply support'; got {combined!r}"
    )
    assert "--provider commander" in combined or "--provider mock" in combined, (
        f"capability error must document the next_action remediation "
        f"(--provider commander / --provider mock); got {combined!r}"
    )


# ---------------------------------------------------------------------------
# Test 3 — --dry-run honoured (no apply method invoked)
# ---------------------------------------------------------------------------


def test_cli_apply_admin_bootstrap_dry_run_passes_through(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """--dry-run renders the plan and exits; no apply provider method called."""
    manifest_path = _admin_bootstrap_yaml(tmp_path)
    spy = _DispatchSpyMockProvider(MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY)
    monkeypatch.setattr(cli_main_module, "MockProvider", lambda manifest_name: spy)

    result = _run_cli(
        [
            "--provider",
            "mock",
            "apply",
            str(manifest_path),
            "--dry-run",
        ],
    )

    # Dry-run with changes present exits 2 (EXIT_CHANGES).
    assert result.exit_code == EXIT_CHANGES, (
        f"expected EXIT_CHANGES (2); got exit={result.exit_code}; "
        f"output={result.output!r}"
    )
    assert spy.apply_admin_bootstrap_calls == 0, (
        "--dry-run must NOT invoke apply_msp_target_admin_bootstrap_plan"
    )
    assert spy.apply_plan_calls == 0, "--dry-run must NOT invoke apply_plan either"


# ---------------------------------------------------------------------------
# Test 4 — click CLI matches in-process shim dispatch
# ---------------------------------------------------------------------------


def test_cli_apply_admin_bootstrap_matches_in_process_shim_dispatch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The two parallel dispatchers MUST resolve to the same provider method.

    Loads the same manifest through both:
      a) ``CliRunner().invoke(main, ["apply", ...])`` — click apply path.
      b) ``_apply_manifest(..., ApplyOptions(auto_approve=True))`` — in-process shim path.

    Both MUST invoke ``apply_msp_target_admin_bootstrap_plan`` exactly once
    and NEVER invoke ``apply_plan``. If they diverge, this test fails —
    catching exactly the bug ZZ found.
    """
    manifest_path = _admin_bootstrap_yaml(tmp_path)

    # Path (a) — click CLI apply.
    cli_spy = _DispatchSpyMockProvider(MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY)
    monkeypatch.setattr(cli_main_module, "MockProvider", lambda manifest_name: cli_spy)
    cli_result = _run_cli(
        [
            "--provider",
            "mock",
            "apply",
            str(manifest_path),
            "--auto-approve",
        ],
    )
    assert cli_result.exit_code == EXIT_OK, (
        f"click apply path failed: exit={cli_result.exit_code}; output={cli_result.output!r}"
    )

    # Path (b) — in-process shim. Re-monkeypatch with a fresh spy so call
    # counts don't bleed across paths.
    shim_spy = _DispatchSpyMockProvider(MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY)
    monkeypatch.setattr(cli_main_module, "MockProvider", lambda manifest_name: shim_spy)
    shim_exit = _apply_manifest(
        manifest_path,
        "mock",
        ApplyOptions(auto_approve=True),
    )
    assert shim_exit == EXIT_OK, f"in-process shim path failed: exit={shim_exit}"

    # Both paths reach the same family-specific method.
    assert cli_spy.apply_admin_bootstrap_calls == shim_spy.apply_admin_bootstrap_calls == 1, (
        f"click CLI dispatched {cli_spy.apply_admin_bootstrap_calls} call(s); "
        f"in-process shim dispatched {shim_spy.apply_admin_bootstrap_calls} call(s). "
        "Expected exactly 1 from each — the parallel dispatchers diverged."
    )
    # Neither path falls back to apply_plan.
    assert cli_spy.apply_plan_calls == shim_spy.apply_plan_calls == 0, (
        f"click CLI fell back to apply_plan {cli_spy.apply_plan_calls} time(s); "
        f"shim fell back {shim_spy.apply_plan_calls} time(s). "
        "Expected zero fallbacks — click apply must dispatch to the family method."
    )


# ---------------------------------------------------------------------------
# Test 5 — defense-in-depth: outcomes contain no password-like fields.
#
# This is a re-assertion of the G2 contract (test_msp_target_admin_bootstrap_apply.py
# already covers the provider-side wire); here we ensure the click-apply path
# doesn't leak anything that the shim path doesn't.
# ---------------------------------------------------------------------------


def test_cli_apply_admin_bootstrap_outcomes_contain_no_password(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Click apply rendering must never echo password/secret/token strings."""
    manifest_path = _admin_bootstrap_yaml(tmp_path)
    spy = _DispatchSpyMockProvider(MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY)
    monkeypatch.setattr(cli_main_module, "MockProvider", lambda manifest_name: spy)

    result = _run_cli(
        [
            "--provider",
            "mock",
            "apply",
            str(manifest_path),
            "--auto-approve",
        ],
    )
    assert result.exit_code == EXIT_OK
    lowered = result.output.lower()
    for forbidden in ("password", "temp_password", "master_password", "hunter2"):
        assert forbidden not in lowered, (
            f"forbidden token {forbidden!r} present in click apply stdout; "
            f"full output: {result.output!r}"
        )
