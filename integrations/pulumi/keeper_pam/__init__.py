"""
Keeper PAM Pulumi Provider (dynamic provider).

Wraps Keeper Manifest commands so Pulumi projects can manage Keeper PAM resources
using standard Pulumi resource lifecycle (create, read, update, delete).

Install:
  pip install pulumi pulumi_keeper_pam  # once published
  # or from local:
  pip install -e /path/to/keeper-manifest/pulumi/

Usage:
  import pulumi_keeper_pam as pam
  env = pam.PamEnvironment("acme-lab",
      manifest_path="manifest.yaml",
      dry_run=False)
  pulumi.export("plan_summary", env.plan_summary)
"""

from __future__ import annotations

import json
import os
import subprocess
from typing import Any

from keeper_manifest.core.resource_limits import (
    ResourceLimitError,
    json_loads_limited,
    positive_int_env,
)

try:
    from pulumi import Input, Output, ResourceOptions
    from pulumi.dynamic import CreateResult, DiffResult, Resource, ResourceProvider, UpdateResult

    _PULUMI_AVAILABLE = True
except ImportError:
    _PULUMI_AVAILABLE = False
    Resource = object  # type: ignore[assignment,misc]
    ResourceProvider = object  # type: ignore[assignment,misc]

DEFAULT_PULUMI_COMMAND_TIMEOUT_SECONDS = 300
DEFAULT_PULUMI_MAX_STDOUT_BYTES = 5 * 1024 * 1024
DEFAULT_PULUMI_MAX_JSON_DEPTH = 64


def _pulumi_command_timeout_seconds() -> int:
    return positive_int_env(
        "KEEPER_MANIFEST_PULUMI_COMMAND_TIMEOUT_SECONDS",
        DEFAULT_PULUMI_COMMAND_TIMEOUT_SECONDS,
    )


def _pulumi_max_stdout_bytes() -> int:
    return positive_int_env(
        "KEEPER_MANIFEST_PULUMI_MAX_STDOUT_BYTES", DEFAULT_PULUMI_MAX_STDOUT_BYTES
    )


def _pulumi_max_json_depth() -> int:
    return positive_int_env("KEEPER_MANIFEST_PULUMI_MAX_JSON_DEPTH", DEFAULT_PULUMI_MAX_JSON_DEPTH)


def _require_pulumi() -> None:
    if not _PULUMI_AVAILABLE:
        raise ImportError("pulumi package required. pip install pulumi")


def _run_keeper_manifest(
    cmd: str,
    manifest_path: str,
    env_vars: dict[str, str],
    extra_args: list[str] | None = None,
) -> tuple[int, dict[str, Any]]:
    """Run a Keeper Manifest command and return (exit_code, json_output)."""
    args = ["keeper-manifest", cmd, manifest_path]
    if cmd == "plan":
        args.append("--json")
    if extra_args:
        args.extend(extra_args)

    env = os.environ.copy()
    env.update(env_vars)
    try:
        result = subprocess.run(
            args,
            capture_output=True,
            text=True,
            env=env,
            timeout=_pulumi_command_timeout_seconds(),
        )
    except subprocess.TimeoutExpired:
        return 124, {}

    try:
        parsed = json_loads_limited(
            result.stdout or "{}",
            max_bytes=_pulumi_max_stdout_bytes(),
            max_depth=_pulumi_max_json_depth(),
            label="pulumi keeper-manifest stdout",
            byte_limit_name="KEEPER_MANIFEST_PULUMI_MAX_STDOUT_BYTES",
            depth_limit_name="KEEPER_MANIFEST_PULUMI_MAX_JSON_DEPTH",
        )
        data = parsed if isinstance(parsed, dict) else {}
    except (json.JSONDecodeError, ValueError, ResourceLimitError):
        data = {}

    return result.returncode, data


if _PULUMI_AVAILABLE:

    class _PamEnvironmentProvider(ResourceProvider):
        """Pulumi dynamic provider backed by Keeper Manifest CLI."""

        def create(self, props: dict[str, Any]) -> CreateResult:
            _require_pulumi()
            manifest_path = props["manifest_path"]
            dry_run = props.get("dry_run", True)
            env_vars = props.get("env_vars", {})

            extra = ["--auto-approve"]
            if dry_run:
                extra.append("--dry-run")

            exit_code, _ = _run_keeper_manifest("apply", manifest_path, env_vars, extra)
            _, plan_data = _run_keeper_manifest("plan", manifest_path, env_vars)
            summary = plan_data.get("summary", {})

            # Never echo credential-bearing provider inputs into Pulumi state.
            safe_outs = {
                "manifest_path": manifest_path,
                "dry_run": bool(dry_run),
                "plan_summary": json.dumps(summary),
                "exit_code": exit_code,
            }
            return CreateResult(
                id_=f"pam-env:{manifest_path}",
                outs=safe_outs,
            )

        def diff(
            self, _id: str, old_props: dict[str, Any], new_props: dict[str, Any]
        ) -> DiffResult:
            manifest_path = new_props.get("manifest_path", old_props.get("manifest_path", ""))
            env_vars = new_props.get("env_vars", {})
            exit_code, plan_data = _run_keeper_manifest("plan", manifest_path, env_vars)
            summary = plan_data.get("summary", {})
            has_changes = exit_code == 2 or any(
                summary.get(k, 0) > 0 for k in ("create", "update", "delete")
            )
            return DiffResult(changes=has_changes)

        def update(self, _id: str, _old: dict[str, Any], new_props: dict[str, Any]) -> UpdateResult:
            manifest_path = new_props["manifest_path"]
            dry_run = new_props.get("dry_run", True)
            env_vars = new_props.get("env_vars", {})
            extra = ["--auto-approve"]
            if dry_run:
                extra.append("--dry-run")
            exit_code, _ = _run_keeper_manifest("apply", manifest_path, env_vars, extra)
            _, plan_data = _run_keeper_manifest("plan", manifest_path, env_vars)
            summary = plan_data.get("summary", {})
            return UpdateResult(
                outs={
                    "manifest_path": manifest_path,
                    "dry_run": bool(dry_run),
                    "plan_summary": json.dumps(summary),
                    "exit_code": exit_code,
                }
            )

        def delete(self, _id: str, props: dict[str, Any]) -> None:
            # PAM environments are not deleted by Pulumi - they are unmanaged.
            # Keeper Manifest ownership markers prevent accidental deletes.
            import logging

            logging.getLogger(__name__).warning(
                "PamEnvironment delete called - Keeper Manifest does not auto-delete PAM resources. "
                "Run 'keeper-manifest apply --allow-delete' manually if deletion is intended."
            )

    class PamEnvironment(Resource):  # type: ignore[misc]
        """
        A Keeper PAM environment managed by Keeper Manifest.

        Pulumi resource wrapping a Keeper Manifest manifest. On `pulumi up`, runs
        `keeper-manifest apply`. On `pulumi preview`, runs `keeper-manifest plan`.

        :param manifest_path: Path to Keeper Manifest manifest YAML/JSON/HCL file.
        :param dry_run: If True, only plans (no apply). Default True.
        :param env_vars: Keeper credentials (KEEPER_EMAIL etc.) as dict.
        """

        plan_summary: Output[str]
        exit_code: Output[int]

        def __init__(
            self,
            name: str,
            manifest_path: Input[str],
            dry_run: Input[bool] = True,
            env_vars: Input[dict[str, str]] | None = None,
            opts: ResourceOptions | None = None,
        ) -> None:
            _require_pulumi()
            props = {
                "manifest_path": manifest_path,
                "dry_run": dry_run,
                "env_vars": env_vars or {},
                "plan_summary": None,
                "exit_code": None,
            }
            super().__init__(_PamEnvironmentProvider(), name, props, opts)


__all__ = ["PamEnvironment"] if _PULUMI_AVAILABLE else []
