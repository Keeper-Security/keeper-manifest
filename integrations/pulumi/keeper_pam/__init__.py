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
from collections.abc import Iterable, Mapping
from typing import Any

from keeper_manifest.core.redact import redact_command_output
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


_REQUIRED_SUMMARY_KEYS = ("create", "update", "delete", "conflict", "noop")


def _scrub_pulumi_diagnostic(
    cmd: str,
    text: str,
    env_vars: Mapping[str, str],
    *,
    max_chars: int = 500,
) -> str:
    extra: Iterable[str | None] = (
        *env_vars.values(),
        os.environ.get("KEEPER_PASSWORD"),
        os.environ.get("KEEPER_TOTP_SECRET"),
    )
    scrubbed = redact_command_output(f"keeper-manifest {cmd}", text or "", extra_secrets=extra)
    return scrubbed[:max_chars]


def _validate_plan_envelope(
    raw_stdout: str,
    *,
    returncode: int,
    allow_changes: bool,
) -> tuple[bool, dict[str, int], str]:
    """Validate real ``_plan_to_dict`` JSON output and exit-code consistency."""
    if not (raw_stdout or "").strip():
        return False, {}, f"keeper-manifest plan returned empty stdout (exit_code={returncode})"
    try:
        parsed = json_loads_limited(
            raw_stdout,
            max_bytes=_pulumi_max_stdout_bytes(),
            max_depth=_pulumi_max_json_depth(),
            label="pulumi keeper-manifest stdout",
            byte_limit_name="KEEPER_MANIFEST_PULUMI_MAX_STDOUT_BYTES",
            depth_limit_name="KEEPER_MANIFEST_PULUMI_MAX_JSON_DEPTH",
        )
    except ResourceLimitError as exc:
        return False, {}, f"keeper-manifest plan stdout exceeded limits: {exc}"
    except (json.JSONDecodeError, ValueError) as exc:
        return False, {}, f"keeper-manifest plan returned invalid JSON: {exc}"

    if not isinstance(parsed, dict):
        return False, {}, "keeper-manifest plan JSON was not an object"

    raw_summary = parsed.get("summary")
    if not isinstance(raw_summary, dict):
        return False, {}, "keeper-manifest plan JSON missing summary object"

    summary: dict[str, int] = {}
    for key in _REQUIRED_SUMMARY_KEYS:
        if key not in raw_summary:
            return False, {}, f"keeper-manifest plan summary missing required key '{key}'"
        val = raw_summary[key]
        if not isinstance(val, int) or isinstance(val, bool) or val < 0:
            return False, {}, f"keeper-manifest plan summary['{key}'] must be a non-negative int"
        summary[key] = val

    for list_key in ("warnings", "order", "changes"):
        if list_key in parsed and not isinstance(parsed[list_key], list):
            return False, {}, f"keeper-manifest plan '{list_key}' must be a list"

    changes_list = parsed.get("changes")
    if isinstance(changes_list, list):
        for item in changes_list:
            if not isinstance(item, dict):
                return False, {}, "keeper-manifest plan changes entry must be an object"

    pending_mutations = summary["create"] + summary["update"] + summary["delete"]
    if summary["conflict"] != 0:
        return False, {}, f"keeper-manifest plan reported {summary['conflict']} conflict(s)"

    if returncode == 0:
        if pending_mutations != 0:
            return (
                False,
                {},
                "keeper-manifest plan exit_code=0 inconsistent with non-zero pending mutations",
            )
        if isinstance(changes_list, list) and any(
            item.get("kind") not in ("noop", "skip") for item in changes_list
        ):
            return (
                False,
                {},
                "keeper-manifest plan exit_code=0 contained non-noop/skip change entry",
            )
        return True, summary, ""

    if returncode == 2 and allow_changes:
        if pending_mutations <= 0:
            return (
                False,
                {},
                "keeper-manifest plan exit_code=2 inconsistent with zero pending mutations",
            )
        return True, summary, ""

    return False, {}, f"keeper-manifest plan failed with exit_code={returncode}"


def _execute_keeper_manifest_raw(
    cmd: str,
    manifest_path: str,
    env_vars: Mapping[str, str],
    extra_args: list[str] | None = None,
    *,
    provider: str = "commander",
) -> tuple[int, str, str, bool]:
    """Execute Keeper Manifest CLI and return ``(returncode, stdout, stderr, timed_out)``."""
    if (
        not isinstance(manifest_path, str)
        or not manifest_path.strip()
        or manifest_path.startswith("-")
    ):
        raise ValueError(f"invalid manifest_path: {manifest_path!r}")
    if not isinstance(provider, str) or not provider.strip() or provider.startswith("-"):
        raise ValueError(f"invalid provider: {provider!r}")
    args = ["keeper-manifest", cmd, manifest_path, "--provider", provider]
    if cmd == "plan":
        args.append("--json")
    if extra_args:
        args.extend(extra_args)

    env = {
        key: value
        for key, value in os.environ.items()
        if not key.upper().startswith(("KEEPER_", "KSM_"))
    }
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
        return 124, "", "", True
    return result.returncode, result.stdout or "", result.stderr or "", False


def _run_keeper_manifest(
    cmd: str,
    manifest_path: str,
    env_vars: dict[str, str],
    extra_args: list[str] | None = None,
) -> tuple[int, dict[str, Any]]:
    """Run a Keeper Manifest command and return (exit_code, json_output)."""
    returncode, stdout, _stderr, timed_out = _execute_keeper_manifest_raw(
        cmd, manifest_path, env_vars, extra_args
    )
    if timed_out:
        return 124, {}

    try:
        parsed = json_loads_limited(
            stdout or "{}",
            max_bytes=_pulumi_max_stdout_bytes(),
            max_depth=_pulumi_max_json_depth(),
            label="pulumi keeper-manifest stdout",
            byte_limit_name="KEEPER_MANIFEST_PULUMI_MAX_STDOUT_BYTES",
            depth_limit_name="KEEPER_MANIFEST_PULUMI_MAX_JSON_DEPTH",
        )
        data = parsed if isinstance(parsed, dict) else {}
    except (json.JSONDecodeError, ValueError, ResourceLimitError):
        data = {}

    return returncode, data


def _reconcile_pulumi_manifest(
    manifest_path: str,
    *,
    dry_run: bool,
    env_vars: dict[str, str],
) -> dict[str, Any]:
    """Run apply + validated plan --json and fail closed with scrubbed diagnostics."""
    extra = ["--auto-approve"]
    if dry_run:
        extra.append("--dry-run")

    apply_rc, apply_out, apply_err, apply_timed_out = _execute_keeper_manifest_raw(
        "apply", manifest_path, env_vars, extra
    )
    if apply_timed_out:
        raise RuntimeError("keeper-manifest apply timed out")
    allowed_apply_rcs = (0, 2) if dry_run else (0,)
    if apply_rc not in allowed_apply_rcs:
        detail = _scrub_pulumi_diagnostic(
            "apply", apply_err or apply_out or f"exit_code={apply_rc}", env_vars
        )
        raise RuntimeError(f"keeper-manifest apply failed (exit_code={apply_rc}): {detail}")

    plan_rc, plan_out, plan_err, plan_timed_out = _execute_keeper_manifest_raw(
        "plan", manifest_path, env_vars
    )
    if plan_timed_out:
        raise RuntimeError("keeper-manifest plan timed out")

    valid, summary, reason = _validate_plan_envelope(
        plan_out, returncode=plan_rc, allow_changes=bool(dry_run)
    )
    if not valid:
        stderr_note = _scrub_pulumi_diagnostic("plan", plan_err, env_vars)
        reason_clean = _scrub_pulumi_diagnostic("plan", reason, env_vars)
        suffix = f" ({stderr_note})" if stderr_note else ""
        raise RuntimeError(f"{reason_clean}{suffix}")

    return {
        "manifest_path": manifest_path,
        "dry_run": bool(dry_run),
        "plan_summary": json.dumps(summary),
        "exit_code": apply_rc,
    }


if _PULUMI_AVAILABLE:

    class _PamEnvironmentProvider(ResourceProvider):
        """Pulumi dynamic provider backed by Keeper Manifest CLI."""

        def create(self, props: dict[str, Any]) -> CreateResult:
            _require_pulumi()
            manifest_path = props["manifest_path"]
            dry_run = bool(props.get("dry_run", True))
            env_vars = dict(props.get("env_vars") or {})
            safe_outs = _reconcile_pulumi_manifest(
                manifest_path, dry_run=dry_run, env_vars=env_vars
            )
            return CreateResult(
                id_=f"pam-env:{manifest_path}",
                outs=safe_outs,
            )

        def diff(
            self, _id: str, old_props: dict[str, Any], new_props: dict[str, Any]
        ) -> DiffResult:
            manifest_path = new_props.get("manifest_path", old_props.get("manifest_path", ""))
            env_vars = dict(new_props.get("env_vars") or {})
            plan_rc, plan_out, plan_err, timed_out = _execute_keeper_manifest_raw(
                "plan", manifest_path, env_vars
            )
            if timed_out:
                raise RuntimeError("keeper-manifest plan timed out")
            valid, summary, reason = _validate_plan_envelope(
                plan_out, returncode=plan_rc, allow_changes=True
            )
            if not valid:
                stderr_note = _scrub_pulumi_diagnostic("plan", plan_err, env_vars)
                reason_clean = _scrub_pulumi_diagnostic("plan", reason, env_vars)
                suffix = f" ({stderr_note})" if stderr_note else ""
                raise RuntimeError(f"{reason_clean}{suffix}")
            has_changes = plan_rc == 2 and (
                summary["create"] + summary["update"] + summary["delete"] > 0
            )
            return DiffResult(changes=has_changes)

        def update(self, _id: str, _old: dict[str, Any], new_props: dict[str, Any]) -> UpdateResult:
            manifest_path = new_props["manifest_path"]
            dry_run = bool(new_props.get("dry_run", True))
            env_vars = dict(new_props.get("env_vars") or {})
            safe_outs = _reconcile_pulumi_manifest(
                manifest_path, dry_run=dry_run, env_vars=env_vars
            )
            return UpdateResult(outs=safe_outs)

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
