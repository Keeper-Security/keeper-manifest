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


def test_c317_terraform_apply_binds_to_private_saved_plan_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C317: apply writes plan to a private 0700 temp file and runs apply <planfile>."""
    import os
    import stat
    import subprocess
    import sys

    observed: list[tuple[list[str], int | None, bool]] = []

    def fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        if cmd[1] == "plan":
            out_arg = next(arg for arg in cmd if arg.startswith("-out="))
            plan_path = Path(out_arg.removeprefix("-out="))
            parent_mode = stat.S_IMODE(plan_path.parent.stat().st_mode)
            plan_path.write_bytes(b"immutable-tf-plan")
            observed.append((list(cmd), parent_mode, plan_path.is_file()))
        else:
            plan_path = Path(cmd[2])
            observed.append((list(cmd), None, plan_path.is_file()))
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(
        "keeper_manifest.providers.terraform_provider._resolve_terraform_bin",
        lambda _workdir: sys.executable,
    )
    monkeypatch.setattr("keeper_manifest.providers.terraform_provider.subprocess.run", fake_run)

    provider = TerraformProvider(workdir=tmp_path, allow_execution=True)
    plan = provider.plan(_terraform_manifest())
    provider.apply(plan)

    assert len(observed) == 2
    plan_cmd, parent_mode, _ = observed[0]
    apply_cmd, _, apply_saw_file = observed[1]
    assert plan_cmd[:2] == [sys.executable, "plan"]
    out_arg = plan_cmd[2]
    assert out_arg.startswith("-out=")
    plan_file = Path(out_arg.removeprefix("-out="))
    if os.name != "nt":
        assert parent_mode == 0o700
    assert apply_cmd == [sys.executable, "apply", str(plan_file)]
    assert "-auto-approve" not in apply_cmd
    assert apply_saw_file is True
    assert not plan_file.exists()
    assert not plan_file.parent.exists()


def test_c317_terraform_apply_rejects_unrelated_workspace_drift(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C317 residual: unrelated HCL changes after plan review must block apply."""
    unrelated = tmp_path / "unrelated.tf"
    unrelated.write_text('resource "terraform_data" "x" { input = "v1" }\n', encoding="utf-8")

    monkeypatch.setattr(
        "keeper_manifest.providers.terraform_provider.subprocess.run",
        lambda *_args, **_kwargs: pytest.fail("Terraform must not run after workspace drift"),
    )

    provider = TerraformProvider(workdir=tmp_path, allow_execution=True)
    plan = provider.plan(_terraform_manifest())

    unrelated.write_text('resource "terraform_data" "x" { input = "v2" }\n', encoding="utf-8")
    with pytest.raises(CapabilityError, match="workspace files changed after Keeper plan review"):
        provider.apply(plan)


def test_c317_terraform_apply_rejects_local_module_drift_and_missing_digest(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C317 residual: local module edits and missing workspace digests must block apply."""
    mod_dir = tmp_path / "modules" / "sub"
    mod_dir.mkdir(parents=True)
    mod_tf = mod_dir / "main.tf"
    mod_tf.write_text('resource "terraform_data" "m" { input = "v1" }\n', encoding="utf-8")

    monkeypatch.setattr(
        "keeper_manifest.providers.terraform_provider.subprocess.run",
        lambda *_args, **_kwargs: pytest.fail("Terraform must not run after module drift"),
    )

    provider = TerraformProvider(workdir=tmp_path, allow_execution=True)
    plan = provider.plan(_terraform_manifest())
    assert plan._terraform_workspace_digest

    mod_tf.write_text('resource "terraform_data" "m" { input = "v2" }\n', encoding="utf-8")
    with pytest.raises(CapabilityError, match="workspace files changed after Keeper plan review"):
        provider.apply(plan)

    plan._terraform_workspace_digest = None
    with pytest.raises(CapabilityError, match="missing the reviewed workspace digest"):
        provider.apply(plan)


def test_c317_terraform_rejects_symlinked_tfvars_and_env_drift(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C317 residual (Codex 330): symlinked inputs and TF_WORKSPACE/TF_VAR_* drift fail closed."""
    outside = tmp_path / "outside.tfvars"
    outside.write_text('input_value = "v1"\n', encoding="utf-8")
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "values.auto.tfvars").symlink_to(outside)

    provider = TerraformProvider(workdir=ws, allow_execution=True)
    with pytest.raises(CapabilityError, match="refusing symlinked Terraform input"):
        provider.plan(_terraform_manifest())

    (ws / "values.auto.tfvars").unlink()
    (ws / "main.tf").write_text(
        'resource "terraform_data" "x" { input = "v1" }\n', encoding="utf-8"
    )
    monkeypatch.setattr(
        "keeper_manifest.providers.terraform_provider.subprocess.run",
        lambda *_args, **_kwargs: pytest.fail("Terraform must not run after env drift"),
    )
    monkeypatch.setenv("TF_WORKSPACE", "default")
    monkeypatch.setenv("TF_VAR_input_value", "v1")
    plan = provider.plan(_terraform_manifest())

    monkeypatch.setenv("TF_WORKSPACE", "alt")
    with pytest.raises(CapabilityError, match="workspace files changed after Keeper plan review"):
        provider.apply(plan)

    monkeypatch.setenv("TF_WORKSPACE", "default")
    monkeypatch.setenv("TF_VAR_input_value", "v2")
    with pytest.raises(CapabilityError, match="workspace files changed after Keeper plan review"):
        provider.apply(plan)


def test_c327_shim_apply_rejects_same_basename_different_manifest_intent(
    tmp_path: Path,
) -> None:
    """C327: prebuilt Plan and PreparedPlan from A/manifest.yaml must fail against B/manifest.yaml."""
    from keeper_manifest import shim
    from keeper_manifest.core.interfaces import ContextIdentity
    from keeper_manifest.core.planner import PreparedPlan

    dir_a = tmp_path / "dir_a"
    dir_b = tmp_path / "dir_b"
    dir_c = tmp_path / "dir_c"
    for d in (dir_a, dir_b, dir_c):
        d.mkdir()

    manifest_a = dir_a / "manifest.yaml"
    manifest_b = dir_b / "manifest.yaml"
    manifest_c = dir_c / "manifest.yaml"
    manifest_a.write_text(
        'version: "1"\n'
        "name: manifest\n"
        "resources:\n"
        "  - uid_ref: res.alpha\n"
        "    title: Alpha\n"
        "    type: pamMachine\n"
        "    host: alpha.example\n"
        '    port: "22"\n',
        encoding="utf-8",
    )
    manifest_b.write_text(
        'version: "1"\n'
        "name: manifest\n"
        "resources:\n"
        "  - uid_ref: res.beta\n"
        "    title: Beta\n"
        "    type: pamMachine\n"
        "    host: beta.example\n"
        '    port: "22"\n',
        encoding="utf-8",
    )
    manifest_c.write_text('version: "1"\nname: manifest\nresources: []\n', encoding="utf-8")

    plan_a = shim.plan(manifest_a, provider="mock")
    res_raw_diff = shim.apply(plan_a, manifest_path=manifest_b, provider="mock", auto_approve=True)
    assert res_raw_diff.exit_code != 0
    assert "Alpha" not in res_raw_diff.stdout
    assert "does not match" in (res_raw_diff.stdout + res_raw_diff.stderr)

    res_raw_empty = shim.apply(plan_a, manifest_path=manifest_c, provider="mock", auto_approve=True)
    assert res_raw_empty.exit_code != 0
    assert "Alpha" not in res_raw_empty.stdout

    prepared_a = PreparedPlan.from_plan(plan_a, context=ContextIdentity(provider="mock"))
    res_prep_diff = shim.apply(
        prepared_a, manifest_path=manifest_b, provider="mock", auto_approve=True
    )
    assert res_prep_diff.exit_code != 0
    assert "Alpha" not in res_prep_diff.stdout
    assert "does not match" in (res_prep_diff.stdout + res_prep_diff.stderr)

    res_prep_empty = shim.apply(
        prepared_a, manifest_path=manifest_c, provider="mock", auto_approve=True
    )
    assert res_prep_empty.exit_code != 0
    assert "Alpha" not in res_prep_empty.stdout

    # Positive control: exact same manifest succeeds.
    res_ok = shim.apply(prepared_a, manifest_path=manifest_a, provider="mock", auto_approve=True)
    assert res_ok.exit_code == 0, res_ok.stderr


def test_c317_terraform_apply_fails_closed_if_saved_plan_missing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C317: apply must not run if terraform plan fails to create the saved plan file."""
    import subprocess
    import sys

    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(
        "keeper_manifest.providers.terraform_provider._resolve_terraform_bin",
        lambda _workdir: sys.executable,
    )
    monkeypatch.setattr("keeper_manifest.providers.terraform_provider.subprocess.run", fake_run)

    provider = TerraformProvider(workdir=tmp_path, allow_execution=True)
    plan = provider.plan(_terraform_manifest())
    with pytest.raises(CapabilityError, match="saved plan file"):
        provider.apply(plan)
    assert len(calls) == 1
    assert calls[0][1] == "plan"


def test_terraform_provider_scrubs_ambient_bash_func_before_user_command_exec(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Rocky Linux BASH_FUNC_* and PROMPT_COMMAND must not trip UserCommandExec."""
    import subprocess
    import sys

    from keeper_manifest.core.boundaries import exec as km_exec

    monkeypatch.setenv("BASH_FUNC_which%%", "() { echo pwned; }")
    monkeypatch.setenv("PROMPT_COMMAND", "echo pwned")
    (tmp_path / ".terraform").mkdir()
    seen_envs: list[dict[str, str]] = []

    def _fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        seen_envs.append(dict(kwargs.get("env") or {}))  # type: ignore[arg-type]
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout=b'{"type":"change_summary","changes":{"add":0,"change":0,"remove":0}}\n',
            stderr=b"",
        )

    monkeypatch.setattr(
        "keeper_manifest.providers.terraform_provider._resolve_terraform_bin",
        lambda _workdir: sys.executable,
    )
    monkeypatch.setattr(km_exec.subprocess, "run", _fake_run)

    provider = TerraformProvider(workdir=tmp_path, allow_execution=True)
    provider.plan(_terraform_manifest())
    assert seen_envs
    assert "BASH_FUNC_which%%" not in seen_envs[0]
    assert "PROMPT_COMMAND" not in seen_envs[0]
