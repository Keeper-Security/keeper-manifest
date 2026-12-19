from __future__ import annotations

from pathlib import Path

import pytest

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.models_terraform import TerraformIntegrationManifestV1
from keeper_manifest.core.schema import load_schema_for_family
from keeper_manifest.providers.terraform_provider import TerraformProvider, render_terraform_hcl


def _terraform_manifest() -> TerraformIntegrationManifestV1:
    return TerraformIntegrationManifestV1.model_validate(
        {
            "schema": "keeper-terraform.v1",
            "resource_mappings": [
                {
                    "keeper_manifest_family": "pam-environment.v1",
                    "tf_resource_type": "secretsmanager_pam_machine",
                    "direction": "keeper_manifest_source",
                }
            ],
        }
    )


def test_terraform_schema_loads() -> None:
    blob = load_schema_for_family("keeper-terraform.v1")

    assert blob["title"]
    assert blob["properties"]["schema"]["const"] == "keeper-terraform.v1"
    assert blob["x-keeper-live-proof"]["status"] in (
        "partial",
        "wired",
        "partial-live",
        "live-proven",
    )


def test_terraform_diff_produces_plan(tmp_path: Path) -> None:
    plan = TerraformProvider(workdir=tmp_path).plan(_terraform_manifest())

    assert [change.kind for change in plan.changes] == [ChangeKind.CREATE]
    assert plan.changes[0].resource_type == "terraform_mapping"
    assert plan.changes[0].reason == (
        "Terraform workspace is not initialized; generated HCL will be created"
    )


def test_terraform_cli_shim_rendered_hcl_includes_mapping() -> None:
    # CLI shim path: keeper_manifest.cli.main routes keeper-terraform.v1 to TerraformProvider.
    hcl = render_terraform_hcl(_terraform_manifest())

    assert "keeper_manifest_resource_mappings" in hcl
    assert 'keeper_manifest_family       = "pam-environment.v1"' in hcl
    assert 'tf_resource_type = "secretsmanager_pam_machine"' in hcl


def test_terraform_dry_run_does_not_write_or_execute(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from keeper_manifest.providers import terraform_provider

    provider = TerraformProvider(workdir=tmp_path)
    plan = provider.plan(_terraform_manifest())
    monkeypatch.setattr(
        terraform_provider.subprocess,
        "run",
        lambda *args, **kwargs: pytest.fail("dry-run invoked terraform"),
    )
    outcomes = provider.apply(plan, dry_run=True)
    assert outcomes and outcomes[0].details["dry_run"] is True
    assert not (tmp_path / terraform_provider.GENERATED_TF).exists()


def test_terraform_generated_file_refuses_symlinks(tmp_path: Path) -> None:
    from keeper_manifest.providers.terraform_provider import GENERATED_TF

    outside = tmp_path / "outside.txt"
    outside.write_text("do not overwrite", encoding="utf-8")
    (tmp_path / GENERATED_TF).symlink_to(outside)
    provider = TerraformProvider(workdir=tmp_path)
    with pytest.raises(CapabilityError, match="symbolic link"):
        provider.plan(_terraform_manifest())
    assert outside.read_text(encoding="utf-8") == "do not overwrite"


def test_terraform_apply_rechecks_symlink_after_plan(tmp_path: Path) -> None:
    from keeper_manifest.providers.terraform_provider import GENERATED_TF

    provider = TerraformProvider(workdir=tmp_path)
    plan = provider.plan(_terraform_manifest())
    outside = tmp_path / "outside.txt"
    outside.write_text("untouched", encoding="utf-8")
    (tmp_path / GENERATED_TF).symlink_to(outside)
    with pytest.raises(CapabilityError, match="symbolic link"):
        provider.apply(plan)
    assert outside.read_text(encoding="utf-8") == "untouched"
