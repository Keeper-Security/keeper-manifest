from __future__ import annotations

from pathlib import Path

from keeper_manifest.core.diff import ChangeKind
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
