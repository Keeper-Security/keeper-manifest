from __future__ import annotations

from pathlib import Path

import pytest
from click.testing import CliRunner

from keeper_manifest.cli.main import main as cli_main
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


def test_cli_plan_refuses_to_execute_initialized_untrusted_terraform_workspace(
    tmp_path: Path,
) -> None:
    manifest = tmp_path / "terraform.yaml"
    manifest.write_text(
        "schema: keeper-terraform.v1\n"
        "resource_mappings:\n"
        "  - keeper_manifest_family: pam-environment.v1\n"
        "    tf_resource_type: secretsmanager_pam_machine\n"
        "    direction: keeper_manifest_source\n",
        encoding="utf-8",
    )
    (tmp_path / ".terraform").mkdir()

    result = CliRunner().invoke(
        cli_main,
        ["--provider", "commander", "plan", str(manifest)],
    )

    assert result.exit_code == 1
    assert "Refusing to execute Terraform workspace code" in result.output
    assert "--allow-terraform-execution" in result.output


def test_cli_plan_explicit_opt_in_executes_only_trusted_terraform_workspace(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest_path = tmp_path / "terraform.yaml"
    manifest_path.write_text(
        "schema: keeper-terraform.v1\n"
        "resource_mappings:\n"
        "  - keeper_manifest_family: pam-environment.v1\n"
        "    tf_resource_type: secretsmanager_pam_machine\n"
        "    direction: keeper_manifest_source\n",
        encoding="utf-8",
    )
    (tmp_path / ".terraform").mkdir()
    observed: dict[str, bool] = {}

    def fake_plan(
        self: TerraformProvider,
        manifest: TerraformIntegrationManifestV1,
        *,
        offline: bool = False,  # noqa: ARG002
    ):
        observed["allow_execution"] = self.allow_execution
        return TerraformProvider.offline_plan(manifest, workdir=self.workdir)

    monkeypatch.setattr(TerraformProvider, "plan", fake_plan)
    result = CliRunner().invoke(
        cli_main,
        [
            "--provider",
            "commander",
            "plan",
            str(manifest_path),
            "--allow-terraform-execution",
        ],
    )

    assert result.exit_code == 2, result.output
    assert observed == {"allow_execution": True}


def test_terraform_provider_api_requires_opt_in_before_workspace_execution(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    (tmp_path / ".terraform").mkdir()
    monkeypatch.setattr(
        "keeper_manifest.providers.terraform_provider.subprocess.run",
        lambda *_args, **_kwargs: pytest.fail("Terraform must not run without explicit opt-in"),
    )

    with pytest.raises(CapabilityError, match="refusing to execute"):
        TerraformProvider(workdir=tmp_path).plan(_terraform_manifest())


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


def test_terraform_provider_api_apply_requires_execution_opt_in(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = TerraformProvider(workdir=tmp_path)
    plan = provider.plan(_terraform_manifest())
    monkeypatch.setattr(
        "keeper_manifest.providers.terraform_provider.subprocess.run",
        lambda *_args, **_kwargs: pytest.fail("Terraform must not run without explicit opt-in"),
    )

    with pytest.raises(CapabilityError, match="refusing to execute"):
        provider.apply(plan)
    assert not (tmp_path / "keeper_pam_generated.tf").exists()
