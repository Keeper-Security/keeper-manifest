"""Terraform delivery provider for ``keeper-terraform.v1`` manifests."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord, Provider
from keeper_manifest.core.models_terraform import (
    TERRAFORM_FAMILY,
    TerraformIntegrationManifestV1,
    TerraformResourceMapping,
)
from keeper_manifest.core.planner import Plan, build_plan

GENERATED_TF = "keeper_pam_generated.tf"
_TERRAFORM_TIMEOUT_SECONDS = 300


def _terraform_child_env() -> dict[str, str]:
    """Copy the current environment without ``KEEPER_*`` or ``TF_CLI_ARGS*`` variables."""
    return {
        k: v
        for k, v in os.environ.items()
        if not k.upper().startswith("KEEPER_") and not k.upper().startswith("TF_CLI_ARGS")
    }


def _resolve_terraform_bin(workdir: Path) -> str:
    """Resolve ``terraform`` from absolute non-CWD/non-workdir ``PATH`` entries."""
    raw_path = os.environ.get("PATH", "")
    blocked_dirs = {
        os.path.realpath(os.getcwd()),
        os.path.realpath(str(workdir)),
    }
    safe_entries: list[str] = []
    for entry in raw_path.split(os.pathsep):
        if not entry or entry == "." or not os.path.isabs(entry):
            continue
        if os.path.realpath(entry) in blocked_dirs:
            continue
        safe_entries.append(entry)
    if safe_entries:
        resolved = shutil.which("terraform", path=os.pathsep.join(safe_entries))
        if resolved:
            return resolved
    raise CapabilityError(
        reason="terraform not found",
        next_action="install terraform on a trusted PATH directory (not the workspace or CWD)",
        resource_type=TERRAFORM_FAMILY,
    )


class TerraformProvider(Provider):
    """Render Keeper Manifest/Terraform mapping HCL and run Terraform."""

    def __init__(
        self,
        workdir: str | Path | None = None,
        *,
        allow_execution: bool = False,
    ) -> None:
        self.workdir = Path(workdir) if workdir is not None else Path.cwd()
        self.allow_execution = allow_execution

    def discover(self) -> list[LiveRecord]:
        """Keeper Manifest plan routing uses :meth:`plan`; generic discovery is empty."""
        return []

    @staticmethod
    def offline_plan(
        manifest: TerraformIntegrationManifestV1,
        *,
        workdir: str | Path | None = None,
    ) -> Plan:
        """Build a Terraform plan from generated HCL on disk without invoking ``terraform``."""
        resolved_workdir = Path(workdir) if workdir is not None else Path.cwd()
        desired_hcl = render_terraform_hcl(manifest)
        target = resolved_workdir / GENERATED_TF
        _reject_generated_symlink(target)
        file_missing = not target.is_file()
        hcl_changed = not file_missing and target.read_text(encoding="utf-8") != desired_hcl
        if file_missing:
            plan = _create_plan(manifest)
        elif hcl_changed:
            plan = _mapping_plan(
                manifest,
                ChangeKind.UPDATE,
                reason=f"generated HCL file {GENERATED_TF} differs from desired mappings",
            )
        else:
            plan = _mapping_plan(
                manifest,
                ChangeKind.NOOP,
                reason=f"generated HCL file {GENERATED_TF} matches desired mappings",
            )
        plan._terraform_manifest = manifest
        return plan

    def plan(
        self,
        manifest: TerraformIntegrationManifestV1,
        *,
        offline: bool = False,
    ) -> Plan:
        """Build a Terraform delivery plan for the manifest mappings.

        Renders desired HCL in memory and diffs it byte-for-byte against the
        generated file on disk BEFORE running ``terraform plan`` so edits to
        ``resource_mappings`` always emit CREATE/UPDATE rather than being masked
        as a permanent NOOP in an initialized workspace.
        """
        initialized = (self.workdir / ".terraform").exists()
        if offline or not initialized:
            return self.offline_plan(manifest, workdir=self.workdir)
        if not self.allow_execution:
            raise CapabilityError(
                reason="refusing to execute Terraform workspace code during planning",
                next_action="set allow_execution=True only for a trusted workspace",
                resource_type=TERRAFORM_FAMILY,
            )

        desired_hcl = render_terraform_hcl(manifest)
        target = self.workdir / GENERATED_TF
        _reject_generated_symlink(target)
        file_missing = not target.is_file()
        hcl_changed = not file_missing and target.read_text(encoding="utf-8") != desired_hcl

        terraform_bin = _resolve_terraform_bin(self.workdir)
        try:
            result = subprocess.run(
                [terraform_bin, "plan", "-json"],
                cwd=self.workdir,
                env=_terraform_child_env(),
                check=False,
                capture_output=True,
                text=True,
                timeout=_TERRAFORM_TIMEOUT_SECONDS,
            )
        except FileNotFoundError as exc:
            raise CapabilityError(
                reason="terraform not found",
                next_action="install terraform or run from an initialized Terraform workspace",
                resource_type=TERRAFORM_FAMILY,
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise CapabilityError(
                reason=f"terraform plan timed out after {_TERRAFORM_TIMEOUT_SECONDS}s",
                next_action="inspect Terraform provider/state backends and retry from the workspace",
                resource_type=TERRAFORM_FAMILY,
            ) from exc
        if result.returncode not in (0, 2):
            raise CapabilityError(
                reason=f"terraform plan failed with exit code {result.returncode}",
                next_action="inspect terraform stderr and workspace initialization",
                resource_type=TERRAFORM_FAMILY,
            )

        if file_missing:
            plan = _mapping_plan(
                manifest,
                ChangeKind.CREATE,
                reason=f"generated HCL file {GENERATED_TF} is missing; will be created",
            )
            plan._terraform_manifest = manifest
            return plan

        if hcl_changed:
            plan = _mapping_plan(
                manifest,
                ChangeKind.UPDATE,
                reason=f"generated HCL file {GENERATED_TF} differs from desired mappings",
            )
            plan._terraform_manifest = manifest
            return plan

        has_changes = _terraform_plan_has_changes(result.stdout)
        plan = _mapping_plan(
            manifest,
            ChangeKind.UPDATE if has_changes else ChangeKind.NOOP,
            reason=None if has_changes else "terraform plan reported no changes",
        )
        plan._terraform_manifest = manifest
        return plan

    def apply(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Write generated HCL and run Terraform plan/apply."""
        manifest = getattr(plan, "_terraform_manifest", None)
        if not isinstance(manifest, TerraformIntegrationManifestV1):
            raise CapabilityError(
                reason="Terraform plan is missing source manifest",
                next_action="build plans with TerraformProvider.plan(manifest) before calling apply",
                resource_type=TERRAFORM_FAMILY,
            )
        if not plan.changes:
            return []
        target = self.workdir / GENERATED_TF
        _reject_generated_symlink(target)
        if dry_run:
            return [
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid="",
                    action=change.kind.value,
                    details={"dry_run": True, "file": str(target), "tool": "terraform"},
                )
                for change in _outcome_changes(plan)
            ]
        if not self.allow_execution:
            raise CapabilityError(
                reason="refusing to execute Terraform workspace code during apply",
                next_action="set allow_execution=True only for a trusted workspace",
                resource_type=TERRAFORM_FAMILY,
            )
        _write_generated_hcl(target, render_terraform_hcl(manifest))
        terraform_bin = _resolve_terraform_bin(self.workdir)
        commands = [[terraform_bin, "plan"], [terraform_bin, "apply", "-auto-approve"]]

        try:
            for command in commands:
                subprocess.run(
                    command,
                    cwd=self.workdir,
                    env=_terraform_child_env(),
                    check=True,
                    text=True,
                    timeout=_TERRAFORM_TIMEOUT_SECONDS,
                )
        except FileNotFoundError as exc:
            raise CapabilityError(
                reason="terraform not found",
                next_action="install terraform and run `terraform init`",
                resource_type=TERRAFORM_FAMILY,
            ) from exc
        except subprocess.CalledProcessError as exc:
            failed = exc.cmd[1] if len(exc.cmd) > 1 else exc.cmd
            raise CapabilityError(
                reason=f"terraform {failed} failed with exit code {exc.returncode}",
                next_action="inspect terraform stderr and generated keeper_pam_generated.tf",
                resource_type=TERRAFORM_FAMILY,
            ) from exc
        except subprocess.TimeoutExpired as exc:
            failed = exc.cmd[1] if isinstance(exc.cmd, list) and len(exc.cmd) > 1 else exc.cmd
            raise CapabilityError(
                reason=f"terraform {failed} timed out after {_TERRAFORM_TIMEOUT_SECONDS}s",
                next_action="inspect Terraform provider/state backends and retry from the workspace",
                resource_type=TERRAFORM_FAMILY,
            ) from exc

        return [
            ApplyOutcome(
                uid_ref=change.uid_ref or "",
                keeper_uid="",
                action=change.kind.value,
                details={"dry_run": dry_run, "file": str(target), "tool": "terraform"},
            )
            for change in _outcome_changes(plan)
        ]

    def apply_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Provider protocol alias for :meth:`apply`."""
        return self.apply(plan, dry_run=dry_run)

    def unsupported_capabilities(self, manifest: object = None) -> list[str]:  # noqa: ARG002
        """Terraform delivery is handled by this provider."""
        return []

    def check_tenant_bindings(self, manifest: object = None) -> list[str]:  # noqa: ARG002
        """No Keeper tenant bindings are checked by the Terraform provider."""
        return []


def render_terraform_hcl(manifest: TerraformIntegrationManifestV1) -> str:
    """Render deterministic HCL for the current mapping-only Terraform model."""
    rows = ",\n".join(_render_mapping(row) for row in manifest.resource_mappings)
    return (
        "# Generated by Keeper Manifest. Do not edit by hand.\n"
        "locals {\n"
        "  keeper_manifest_resource_mappings = [\n"
        f"{rows}\n"
        "  ]\n"
        "}\n"
    )


def _reject_generated_symlink(target: Path) -> None:
    if target.is_symlink():
        raise CapabilityError(
            reason=f"refusing symbolic link for generated Terraform file {target.name}",
            next_action="remove the symbolic link and retry with a regular generated file",
            resource_type=TERRAFORM_FAMILY,
        )


def _write_generated_hcl(target: Path, content: str) -> None:
    """Replace atomically so a raced symlink cannot redirect the generated file."""
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=target.parent, prefix=f".{target.name}.", delete=False
    ) as temporary:
        temp_path = Path(temporary.name)
        try:
            temporary.write(content)
        except BaseException:
            temp_path.unlink(missing_ok=True)
            raise
    try:
        os.replace(temp_path, target)
    finally:
        temp_path.unlink(missing_ok=True)


def _render_mapping(row: TerraformResourceMapping) -> str:
    return (
        "    {\n"
        f'      keeper_manifest_family       = "{_hcl_string(row.keeper_manifest_family)}"\n'
        f'      tf_resource_type = "{_hcl_string(row.tf_resource_type)}"\n'
        f'      direction = "{_hcl_string(row.direction)}"\n'
        "    }"
    )


def _hcl_string(value: str) -> str:
    escaped: list[str] = []
    for ch in value:
        code = ord(ch)
        if ch == "\\":
            escaped.append("\\\\")
        elif ch == '"':
            escaped.append('\\"')
        elif ch == "\n":
            escaped.append("\\n")
        elif ch == "\r":
            escaped.append("\\r")
        elif ch == "\t":
            escaped.append("\\t")
        elif code < 0x20 or code == 0x7F or (0x80 <= code <= 0x9F):
            escaped.append(f"\\u{code:04x}")
        else:
            escaped.append(ch)
    return "".join(escaped).replace("${", "$${").replace("%{", "%%{")


def _create_plan(manifest: TerraformIntegrationManifestV1) -> Plan:
    return _mapping_plan(
        manifest,
        ChangeKind.CREATE,
        reason="Terraform workspace is not initialized; generated HCL will be created",
    )


def _mapping_plan(
    manifest: TerraformIntegrationManifestV1,
    kind: ChangeKind,
    *,
    reason: str | None,
) -> Plan:
    changes = [
        Change(
            kind=kind,
            uid_ref=_mapping_uid_ref(row),
            resource_type="terraform_mapping",
            title=row.tf_resource_type,
            before={} if kind is ChangeKind.CREATE else _mapping_payload(row),
            after=_mapping_payload(row),
            reason=reason,
            manifest_name=TERRAFORM_FAMILY,
        )
        for row in manifest.resource_mappings
    ]
    order = [_mapping_uid_ref(row) for row in manifest.resource_mappings]
    return build_plan(TERRAFORM_FAMILY, changes, order)


def _mapping_payload(row: TerraformResourceMapping) -> dict[str, str]:
    return {
        "keeper_manifest_family": row.keeper_manifest_family,
        "tf_resource_type": row.tf_resource_type,
        "direction": row.direction,
    }


def _mapping_uid_ref(row: TerraformResourceMapping) -> str:
    return f"{row.keeper_manifest_family}:{row.tf_resource_type}"


def _terraform_plan_has_changes(stdout: str) -> bool:
    for line in stdout.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            event = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if not isinstance(event, dict):
            continue
        if _change_summary_has_changes(event):
            return True
        change = event.get("change")
        if isinstance(change, dict) and _actions_have_changes(change.get("actions")):
            return True
        if _actions_have_changes(event.get("actions")):
            return True
    return False


def _change_summary_has_changes(event: dict[str, Any]) -> bool:
    if event.get("type") != "change_summary":
        return False
    changes = event.get("changes")
    if not isinstance(changes, dict):
        return False
    return any(int(changes.get(key) or 0) > 0 for key in ("add", "change", "remove", "import"))


def _actions_have_changes(actions: object) -> bool:
    if not isinstance(actions, list):
        return False
    return any(action != "no-op" for action in actions)


def _outcome_changes(plan: Plan) -> list[Change]:
    ordered = plan.ordered()
    if ordered:
        return ordered
    return plan.noops
