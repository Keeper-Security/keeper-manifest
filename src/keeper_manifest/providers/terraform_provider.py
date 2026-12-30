"""Terraform delivery provider for ``keeper-terraform.v1`` manifests."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from keeper_manifest.core.boundaries import exec as km_exec
from keeper_manifest.core.boundaries import fs as km_fs
from keeper_manifest.core.boundaries.exec import resolve_safe_keeper_executable
from keeper_manifest.core.child_cwd import child_env_for_private_cwd
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord, Provider
from keeper_manifest.core.models_terraform import (
    TERRAFORM_FAMILY,
    TerraformIntegrationManifestV1,
    TerraformResourceMapping,
)
from keeper_manifest.core.path_guard import is_symlink_or_junction
from keeper_manifest.core.planner import Plan, build_plan

GENERATED_TF = "keeper_pam_generated.tf"
_TERRAFORM_TIMEOUT_SECONDS = 300


def _terraform_child_env() -> dict[str, str]:
    """Copy the current environment without ``KEEPER_*``, ``KSM_*``, ``TF_CLI_ARGS*``, or loader hooks."""
    return child_env_for_private_cwd(
        {
            k: v
            for k, v in os.environ.items()
            if not k.upper().startswith(("KEEPER_", "KSM_", "TF_CLI_ARGS"))
        }
    )


def _resolve_terraform_bin(workdir: Path) -> str:
    """Resolve ``terraform`` via the shared safe executable resolver."""
    try:
        return resolve_safe_keeper_executable("terraform", cwd=workdir)
    except (FileNotFoundError, ValueError) as exc:
        raise CapabilityError(
            reason=f"terraform not found or refused on PATH: {exc}",
            next_action=(
                "install terraform on a trusted PATH directory "
                "(not a git checkout, temp dir, venv, or workspace)"
            ),
            resource_type=TERRAFORM_FAMILY,
        ) from exc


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
        from keeper_manifest.core.resource_limits import read_text_limited  # noqa: PLC0415

        file_missing = not target.is_file()
        hcl_changed = (
            not file_missing
            and read_text_limited(
                target,
                max_bytes=5 * 1024 * 1024,
                label="generated Terraform file",
                limit_name="KEEPER_MANIFEST_MAX_MANIFEST_BYTES",
            )
            != desired_hcl
        )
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
        plan._terraform_workspace_digest = _workspace_hcl_digest(resolved_workdir)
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
        from keeper_manifest.core.resource_limits import read_text_limited  # noqa: PLC0415

        file_missing = not target.is_file()
        hcl_changed = (
            not file_missing
            and read_text_limited(
                target,
                max_bytes=5 * 1024 * 1024,
                label="generated Terraform file",
                limit_name="KEEPER_MANIFEST_MAX_MANIFEST_BYTES",
            )
            != desired_hcl
        )

        terraform_bin = _resolve_terraform_bin(self.workdir)
        try:
            resolved = km_exec.UserCommandExec.resolve_and_audit(
                [terraform_bin, "plan", "-json"],
                cwd=self.workdir,
            )
            with tempfile.TemporaryFile() as out_file, tempfile.TemporaryFile() as err_file:
                result = km_exec.UserCommandExec.run(
                    resolved,
                    env=_terraform_child_env(),
                    stdout=out_file.fileno(),
                    stderr=err_file.fileno(),
                    timeout=_TERRAFORM_TIMEOUT_SECONDS,
                )
                out_file.seek(0)
                stdout_bytes = out_file.read()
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
            plan._terraform_workspace_digest = _workspace_hcl_digest(self.workdir)
            return plan

        if hcl_changed:
            plan = _mapping_plan(
                manifest,
                ChangeKind.UPDATE,
                reason=f"generated HCL file {GENERATED_TF} differs from desired mappings",
            )
            plan._terraform_manifest = manifest
            plan._terraform_workspace_digest = _workspace_hcl_digest(self.workdir)
            return plan

        if isinstance(result.stdout, str):
            stdout_text = result.stdout
        elif isinstance(result.stdout, bytes):
            stdout_text = result.stdout.decode("utf-8", errors="replace")
        else:
            stdout_text = stdout_bytes.decode("utf-8", errors="replace")
        has_changes = _terraform_plan_has_changes(stdout_text)
        plan = _mapping_plan(
            manifest,
            ChangeKind.UPDATE if has_changes else ChangeKind.NOOP,
            reason=None if has_changes else "terraform plan reported no changes",
        )
        plan._terraform_manifest = manifest
        plan._terraform_workspace_digest = _workspace_hcl_digest(self.workdir)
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
        expected_ws_digest = getattr(plan, "_terraform_workspace_digest", None)
        if not expected_ws_digest:
            raise CapabilityError(
                reason=(
                    "Terraform plan is missing the reviewed workspace digest "
                    "(cannot verify unrelated HCL/tfvars did not drift)"
                ),
                next_action="build plans with TerraformProvider.plan(manifest) before applying",
                resource_type=TERRAFORM_FAMILY,
            )
        current_ws_digest = _workspace_hcl_digest(self.workdir)
        if current_ws_digest != expected_ws_digest:
            raise CapabilityError(
                reason=(
                    "Terraform workspace files changed after Keeper plan review "
                    "(unrelated or modified HCL/tfvars not covered by the reviewed plan)"
                ),
                next_action=(
                    "re-run `keeper-manifest plan` to review the updated workspace before applying"
                ),
                resource_type=TERRAFORM_FAMILY,
            )
        _write_generated_hcl(target, render_terraform_hcl(manifest))
        terraform_bin = _resolve_terraform_bin(self.workdir)

        try:
            tf_env = _terraform_child_env()
            with km_fs.private_temp_root(prefix="km-tf-plan-") as tmp_root:
                plan_file = tmp_root.path / "plan.tfplan"
                plan_cmd = [terraform_bin, "plan", f"-out={plan_file}"]
                resolved_plan = km_exec.UserCommandExec.resolve_and_audit(
                    plan_cmd,
                    cwd=self.workdir,
                )
                plan_proc = km_exec.UserCommandExec.run(
                    resolved_plan,
                    env=tf_env,
                    timeout=_TERRAFORM_TIMEOUT_SECONDS,
                )
                if plan_proc.returncode != 0:
                    raise CapabilityError(
                        reason=f"terraform plan failed with exit code {plan_proc.returncode}",
                        next_action="inspect terraform stderr and generated keeper_pam_generated.tf",
                        resource_type=TERRAFORM_FAMILY,
                    )
                try:
                    plan_stat = os.lstat(plan_file)
                except OSError as exc:
                    raise CapabilityError(
                        reason="terraform plan did not create the expected saved plan file",
                        next_action="inspect terraform stderr and ensure the workspace supports `-out`",
                        resource_type=TERRAFORM_FAMILY,
                    ) from exc
                if not stat.S_ISREG(plan_stat.st_mode):
                    raise CapabilityError(
                        reason="terraform saved plan path is not a regular file",
                        next_action="inspect the private temp directory and retry terraform apply",
                        resource_type=TERRAFORM_FAMILY,
                    )
                apply_cmd = [terraform_bin, "apply", str(plan_file)]
                resolved_apply = km_exec.UserCommandExec.resolve_and_audit(
                    apply_cmd,
                    cwd=self.workdir,
                )
                apply_proc = km_exec.UserCommandExec.run(
                    resolved_apply,
                    env=tf_env,
                    timeout=_TERRAFORM_TIMEOUT_SECONDS,
                )
                if apply_proc.returncode != 0:
                    raise CapabilityError(
                        reason=f"terraform apply failed with exit code {apply_proc.returncode}",
                        next_action="inspect terraform stderr and generated keeper_pam_generated.tf",
                        resource_type=TERRAFORM_FAMILY,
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


_WORKSPACE_INPUT_SUFFIXES = (".tf", ".tf.json", ".tfvars", ".tfvars.json")


def _workspace_hcl_digest(workdir: Path) -> str:
    """Compute a deterministic SHA-256 digest over Terraform workspace inputs and env.

    Walks *workdir* recursively (skipping ``.terraform`` and ``.git``) and fails
    closed on symlinked subdirectories or input files so an external writer
    cannot alter applied intent via a symlink target (C317 residual). Also binds
    ``.terraform/environment`` and the effective child environment
    (``TF_WORKSPACE``, ``TF_VAR_*``, ``TF_DATA_DIR``, etc.) without logging any
    values. Excludes top-level ``GENERATED_TF`` (written by ``apply``).
    """
    hasher = hashlib.sha256()
    if not workdir.is_dir():
        hasher.update(b"<missing-workdir>")
        return hasher.hexdigest()
    entries: list[tuple[str, bytes]] = []
    for root, dirs, files in os.walk(workdir, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in {".terraform", ".git"})
        root_path = Path(root)
        for d in dirs:
            dpath = root_path / d
            if is_symlink_or_junction(dpath):
                rel = dpath.relative_to(workdir).as_posix()
                raise CapabilityError(
                    reason=(
                        f"refusing symlinked directory {rel!r} inside Terraform workspace (C317)"
                    ),
                    next_action="replace the symlink with a real directory or exclude it",
                    resource_type=TERRAFORM_FAMILY,
                )
        for name in sorted(files):
            fpath = root_path / name
            rel = fpath.relative_to(workdir).as_posix()
            if rel == GENERATED_TF:
                continue
            if name == ".terraform.lock.hcl" or name.endswith(_WORKSPACE_INPUT_SUFFIXES):
                if is_symlink_or_junction(fpath):
                    raise CapabilityError(
                        reason=(
                            f"refusing symlinked Terraform input {rel!r} inside workspace (C317)"
                        ),
                        next_action="replace the symlink with a regular file inside the workspace",
                        resource_type=TERRAFORM_FAMILY,
                    )
                if fpath.is_file():
                    try:
                        data = km_fs.read_bytes_limited(
                            fpath,
                            max_bytes=5 * 1024 * 1024,
                            label="Terraform workspace input",
                            limit_name="KEEPER_MANIFEST_MAX_MANIFEST_BYTES",
                        )
                    except OSError as exc:
                        raise CapabilityError(
                            reason=(
                                f"failed to read Terraform input {rel!r} inside workspace: "
                                f"{type(exc).__name__}"
                            ),
                            next_action="ensure the workspace input file is readable before running plan or apply",
                            resource_type=TERRAFORM_FAMILY,
                        ) from exc
                    entries.append((rel, data))
    tf_env_file = workdir / ".terraform" / "environment"
    if is_symlink_or_junction(tf_env_file):
        raise CapabilityError(
            reason="refusing symlinked .terraform/environment file (C317)",
            next_action="remove the symlink and select a normal Terraform workspace",
            resource_type=TERRAFORM_FAMILY,
        )
    if tf_env_file.is_file():
        try:
            env_data = km_fs.read_bytes_limited(
                tf_env_file,
                max_bytes=64 * 1024,
                label="Terraform active workspace file",
                limit_name="KEEPER_MANIFEST_MAX_MANIFEST_BYTES",
            )
        except OSError as exc:
            raise CapabilityError(
                reason=f"failed to read .terraform/environment: {type(exc).__name__}",
                next_action="ensure .terraform/environment is readable before running plan or apply",
                resource_type=TERRAFORM_FAMILY,
            ) from exc
        entries.append((".terraform/environment", env_data))
    for rel, data in sorted(entries, key=lambda item: item[0]):
        hasher.update(rel.encode("utf-8"))
        hasher.update(b"\x00")
        hasher.update(str(len(data)).encode("ascii"))
        hasher.update(b":")
        hasher.update(data)
        hasher.update(b"\n")
    # Bind effective Terraform child env (TF_WORKSPACE, TF_VAR_*, TF_DATA_DIR, etc.).
    env_hasher = hashlib.sha256()
    for k, v in sorted(_terraform_child_env().items()):
        if k.upper().startswith(
            ("TF_", "AWS_", "AZURE_", "ARM_", "GOOGLE_", "GCLOUD_", "CLOUDSDK_")
        ):
            env_hasher.update(k.encode("utf-8"))
            env_hasher.update(b"=")
            env_hasher.update(v.encode("utf-8"))
            env_hasher.update(b"\x00")
    hasher.update(b"__env__:")
    hasher.update(env_hasher.digest())
    return hasher.hexdigest()


def _reject_generated_symlink(target: Path) -> None:
    if is_symlink_or_junction(target):
        raise CapabilityError(
            reason=f"refusing symbolic link for generated Terraform file {target.name}",
            next_action="remove the symbolic link and retry with a regular generated file",
            resource_type=TERRAFORM_FAMILY,
        )


def _write_generated_hcl(target: Path, content: str) -> None:
    """Replace atomically (``dir_fd`` on POSIX, handle-pinned NTFS on Windows)."""
    from keeper_manifest.core.path_guard import atomic_write_text  # noqa: PLC0415

    atomic_write_text(target, content, mode=0o600, label="generated Terraform file")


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
