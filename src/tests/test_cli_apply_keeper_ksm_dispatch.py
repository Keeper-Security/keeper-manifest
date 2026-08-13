"""D.4 - CLI dispatches keeper-ksm.v1 apply with typed ``manifest`` kwarg (Y₁.3).

Guards click ``apply`` vs in-process shim parity: ``provider.apply_ksm_plan`` must
receive ``manifest=bundle.ksm`` so ``target_mc``-scoped applies hit
``_with_mc_context`` in Commander (Sibling-D Y₁.3). Same divergence class as
ZZ2 / L082 (admin_bootstrap).
"""

from __future__ import annotations

import importlib
from pathlib import Path
from typing import Any

import pytest
import yaml
from click.testing import CliRunner

from keeper_manifest.cli import main
from keeper_manifest.cli.main import EXIT_OK
from keeper_manifest.core.models_ksm import KSM_FAMILY, KsmManifestV1
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers import KsmMockProvider

cli_main_module = importlib.import_module("keeper_manifest.cli.main")


def _write_ksm_manifest(tmp_path: Path, extra: dict[str, Any] | None = None) -> Path:
    doc: dict[str, Any] = {
        "schema": KSM_FAMILY,
        "apps": [{"uid_ref": "app.api", "name": "API Service"}],
    }
    if extra:
        doc.update(extra)
    path = tmp_path / "ksm.yaml"
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return path


class _KsmApplySpy(KsmMockProvider):
    """Records ``apply_ksm_plan`` kwargs; delegates to real mock apply."""

    def __init__(self, manifest_name: str | None = None) -> None:
        super().__init__(manifest_name)
        self.apply_ksm_calls: list[dict[str, Any]] = []

    def apply_ksm_plan(  # type: ignore[override]
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
        manifest: Any = None,
    ) -> list[Any]:
        self.apply_ksm_calls.append({"plan": plan, "dry_run": dry_run, "manifest": manifest})
        return super().apply_ksm_plan(plan, dry_run=dry_run, manifest=manifest)


def _run_cli(args: list[str]) -> Any:
    return CliRunner().invoke(main, args, catch_exceptions=False)


def test_cli_apply_keeper_ksm_passes_typed_manifest_when_target_mc_set(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Click apply with ``target_mc`` → ``apply_ksm_plan(..., manifest=typed KsmManifestV1)."""
    path = _write_ksm_manifest(tmp_path, {"target_mc": 329108})
    spy = _KsmApplySpy("ksm-cli-dispatch")
    monkeypatch.setattr(cli_main_module, "KsmMockProvider", lambda manifest_name: spy)

    result = _run_cli(["--provider", "mock", "apply", str(path), "--auto-approve"])

    assert result.exit_code == EXIT_OK, result.output
    assert len(spy.apply_ksm_calls) == 1
    manifest = spy.apply_ksm_calls[0]["manifest"]
    assert manifest is not None
    assert isinstance(manifest, KsmManifestV1)
    assert manifest.target_mc == 329108


def test_cli_apply_keeper_ksm_passes_typed_manifest_without_target_mc(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Click apply without ``target_mc`` → still pass ``bundle.ksm`` (back-compat / MSP path)."""
    path = _write_ksm_manifest(tmp_path)
    spy = _KsmApplySpy("ksm-cli-dispatch")
    monkeypatch.setattr(cli_main_module, "KsmMockProvider", lambda manifest_name: spy)

    result = _run_cli(["--provider", "mock", "apply", str(path), "--auto-approve"])

    assert result.exit_code == EXIT_OK, result.output
    assert len(spy.apply_ksm_calls) == 1
    manifest = spy.apply_ksm_calls[0]["manifest"]
    assert manifest is not None
    assert isinstance(manifest, KsmManifestV1)
    assert manifest.target_mc is None
