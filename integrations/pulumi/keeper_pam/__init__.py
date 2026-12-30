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
import re
import stat
import subprocess
import sys
import tempfile
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from keeper_manifest.core.boundaries import _win_ntfs
from keeper_manifest.core.boundaries.fs import PrivateTempRoot, private_temp_root
from keeper_manifest.core.redact import redact_command_output
from keeper_manifest.core.resource_limits import (
    ResourceLimitError,
    json_loads_limited,
    positive_int_env,
)
from keeper_manifest.core.safe_subprocess import (
    _check_writable_untrusted_parent,
    scrubbed_env,
    trusted_system_path,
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
_BLOCKED_ENV_KEYS: frozenset[str] = frozenset(
    {
        "PATH",
        "GIT_EXTERNAL_DIFF",
        "GIT_SSH_COMMAND",
        "GIT_ASKPASS",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_CONFIG_NOSYSTEM",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_PARAMETERS",
        "SSH_ASKPASS",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "PYTHONINSPECT",
        "PYTHONOPT",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PYTHONHOME",
        "PYTHONUSERBASE",
        "NODE_OPTIONS",
        "PERL5OPT",
        "RUBYOPT",
        "BASH_ENV",
        "ENV",
        "PROMPT_COMMAND",
        "IFS",
        "SHELLOPTS",
        "BASHOPTS",
        "CDPATH",
        "GLOBIGNORE",
        "CLASSPATH",
        "OPENSSL_CONF",
        "OPENSSL_MODULES",
        "OPENSSL_ENGINES",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "CURL_CA_BUNDLE",
        "REQUESTS_CA_BUNDLE",
        "KEEPER_SSL_CERT_FILE",
        "KEEPER_MANIFEST_LOGIN_HELPER",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
    }
)
_BLOCKED_ENV_PREFIXES: tuple[str, ...] = (
    "LD_",
    "DYLD_",
    "BASH_FUNC_",
    "TF_CLI_ARGS",
    "GIT_CONFIG_KEY_",
    "GIT_CONFIG_VALUE_",
)


def _validate_env_vars_overlay(env_vars: Mapping[str, str]) -> None:
    for key in env_vars:
        upper = key.upper()
        if upper in _BLOCKED_ENV_KEYS or any(
            upper.startswith(prefix) for prefix in _BLOCKED_ENV_PREFIXES
        ):
            raise ValueError(f"refusing disallowed env_vars override: {key!r}")


def _untrusted_executable_roots() -> list[Path]:
    roots: list[Path] = []
    try:
        cwd = Path.cwd().resolve()
    except OSError:
        cwd = None
    if cwd is not None:
        if cwd != cwd.parent:
            roots.append(cwd)
        for directory in (cwd, *cwd.parents):
            if (directory / ".git").exists():
                if directory != directory.parent:
                    roots.append(directory)
                break
    try:
        tmp_raw = Path(tempfile.gettempdir())
        if tmp_raw != tmp_raw.parent:
            roots.append(tmp_raw)
        tmp_root = tmp_raw.resolve()
        if tmp_root != tmp_root.parent and tmp_root not in roots:
            roots.append(tmp_root)
    except OSError:
        pass
    if os.name == "posix":
        for sys_tmp in (Path("/tmp"), Path("/tmp").resolve(strict=False)):  # nosec B108
            if sys_tmp != sys_tmp.parent and sys_tmp not in roots:
                roots.append(sys_tmp)
    return roots


def _is_trusted_exec_path(path: Path, untrusted_roots: list[Path]) -> bool:
    for candidate in (Path(os.path.abspath(path)), path.resolve(strict=False)):
        for root in untrusted_roots:
            if candidate == root or candidate.is_relative_to(root):
                return False
    return True


def _symlink_chain_is_trusted(path: Path, untrusted_roots: list[Path]) -> bool:
    """Ensure *path*, every symlink hop, and its resolved target stay outside untrusted roots."""
    current = path
    seen: set[str] = set()
    for _ in range(32):
        key = os.path.abspath(current)
        if key in seen:
            return False
        seen.add(key)
        if not _is_trusted_exec_path(Path(key), untrusted_roots):
            return False
        if not current.is_symlink():
            return _is_trusted_exec_path(current.resolve(strict=False), untrusted_roots)
        try:
            link_target = os.readlink(current)
        except OSError:
            return False
        current = (
            Path(link_target) if os.path.isabs(link_target) else (current.parent / link_target)
        )
    return False


def _resolve_keeper_manifest_executable(pre_overlay_path: str | None) -> tuple[str, str]:
    """Resolve ``keeper-manifest`` strictly from pre-overlay absolute, trusted PATH dirs."""
    raw_path = pre_overlay_path or ""
    safe_entries: list[str] = []
    untrusted_roots = _untrusted_executable_roots()
    candidate_names = (
        ("keeper-manifest", "keeper-manifest.exe", "keeper-manifest.cmd", "keeper-manifest.bat")
        if os.name == "nt"
        else ("keeper-manifest",)
    )
    for entry in raw_path.split(os.pathsep):
        if not entry or entry == "." or not os.path.isabs(entry):
            continue
        entry_path = Path(entry)
        if not _symlink_chain_is_trusted(entry_path, untrusted_roots):
            for cand_name in candidate_names:
                untrusted_candidate = entry_path / cand_name
                if untrusted_candidate.exists() or untrusted_candidate.is_symlink():
                    raise ValueError(
                        f"refusing to execute 'keeper-manifest' from untrusted location: "
                        f"{untrusted_candidate}"
                    )
            continue
        safe_entries.append(entry)
    resolved_exe: str | None = None
    for entry in safe_entries:
        entry_dir = Path(entry).resolve(strict=False)
        for cand_name in candidate_names:
            candidate = entry_dir / cand_name
            if not candidate.exists() and not candidate.is_symlink():
                continue
            if not _symlink_chain_is_trusted(candidate, untrusted_roots):
                raise ValueError(
                    f"refusing to execute 'keeper-manifest' from untrusted location: {candidate}"
                )
            target = candidate.resolve(strict=False)
            if target.is_file() and os.access(target, os.X_OK):
                try:
                    _check_writable_untrusted_parent("keeper-manifest", str(candidate))
                except FileNotFoundError as exc:
                    raise ValueError(
                        f"refusing to execute 'keeper-manifest' from untrusted location: {exc}"
                    ) from exc
                resolved_exe = str(target)
                break
        if resolved_exe:
            break
    if not resolved_exe:
        raise FileNotFoundError(
            "keeper-manifest binary not found in pre-overlay absolute PATH entries"
        )
    return resolved_exe, trusted_system_path()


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
        or manifest_path.lstrip().startswith("-")
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in manifest_path)
    ):
        raise ValueError(f"invalid manifest_path: {manifest_path!r}")
    if (
        not isinstance(provider, str)
        or not provider.strip()
        or provider.lstrip().startswith("-")
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in provider)
    ):
        raise ValueError(f"invalid provider: {provider!r}")
    _validate_env_vars_overlay(env_vars)
    keeper_exe, safe_path = _resolve_keeper_manifest_executable(os.environ.get("PATH"))
    args = [keeper_exe, cmd, manifest_path, "--provider", provider]
    if cmd == "plan":
        args.append("--json")
    if extra_args:
        args.extend(extra_args)

    env = scrubbed_env()
    env.update(env_vars)
    if safe_path:
        env["PATH"] = safe_path
    else:
        env.pop("PATH", None)
    try:
        result = subprocess.run(
            args,
            capture_output=True,
            text=True,
            env=env,
            shell=False,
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


def _win_fd_to_handle(fd: int) -> int:
    if sys.platform == "win32":
        import msvcrt

        return int(msvcrt.get_osfhandle(fd))
    raise RuntimeError("Windows OS handle conversion is unavailable on this platform")


def _verify_windows_private_plan_dir(plan_root: PrivateTempRoot, *, label: str) -> None:
    expected_id = _win_ntfs.handle_dev_ino(plan_root._pinned_win_handle(), label=label)
    _canonical, dir_handle, _st = _win_ntfs.open_dir_handle_no_follow(
        plan_root.path,
        label=label,
        private=True,
        verify_existing_target=True,
    )
    try:
        actual_id = _win_ntfs.handle_dev_ino(dir_handle, label=label)
        if actual_id != expected_id:
            raise ValueError(f"{label} identity changed")
        _win_ntfs.verify_private_handle_dacl(
            dir_handle,
            require_protected=True,
            label=label,
        )
    finally:
        _win_ntfs.close_handle(dir_handle)


def _verify_windows_private_plan_file(
    plan_root: PrivateTempRoot,
    leaf: str,
    *,
    dir_label: str,
    file_label: str,
) -> None:
    expected_id = _win_ntfs.handle_dev_ino(plan_root._pinned_win_handle(), label=dir_label)
    _canonical, dir_handle, _st = _win_ntfs.open_dir_handle_no_follow(
        plan_root.path,
        label=dir_label,
        private=True,
        verify_existing_target=True,
    )
    try:
        actual_id = _win_ntfs.handle_dev_ino(dir_handle, label=dir_label)
        if actual_id != expected_id:
            raise ValueError(f"{dir_label} identity changed")
        _win_ntfs.verify_private_handle_dacl(
            dir_handle,
            require_protected=True,
            label=dir_label,
        )
        fd = _win_ntfs.open_child_rw_fd(
            dir_handle,
            leaf,
            access="rb",
            create=False,
            reject_hardlinks=True,
            private=True,
            label=file_label,
        )
        try:
            _win_ntfs.verify_private_handle_dacl(
                _win_fd_to_handle(fd),
                require_protected=True,
                label=file_label,
            )
        finally:
            os.close(fd)
    finally:
        _win_ntfs.close_handle(dir_handle)


@contextmanager
def _pulumi_plan_dir() -> Iterator[tuple[str, PrivateTempRoot | None]]:
    if os.name == "nt":
        with private_temp_root(prefix="km-pulumi-plan-") as plan_root:
            _verify_windows_private_plan_dir(plan_root, label="temporary plan directory")
            yield str(plan_root.path), plan_root
        return
    with tempfile.TemporaryDirectory(prefix="km-pulumi-plan-") as plan_dir:
        dir_stat = os.lstat(plan_dir)
        if (
            not stat.S_ISDIR(dir_stat.st_mode)
            or (stat.S_IMODE(dir_stat.st_mode) & 0o077) != 0
            or (hasattr(os, "geteuid") and dir_stat.st_uid != os.geteuid())
        ):
            raise RuntimeError("temporary plan directory is not private (0700)")
        yield plan_dir, None


def _reconcile_pulumi_manifest(
    manifest_path: str,
    *,
    dry_run: bool,
    env_vars: dict[str, str],
) -> dict[str, Any]:
    """Run approved plan/apply + validated plan --json and fail closed with scrubbed diagnostics."""
    if dry_run:
        extra = ["--auto-approve", "--dry-run"]
        apply_rc, apply_out, apply_err, apply_timed_out = _execute_keeper_manifest_raw(
            "apply", manifest_path, env_vars, extra
        )
        if apply_timed_out:
            raise RuntimeError("keeper-manifest apply timed out")
        if apply_rc not in (0, 2):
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
            plan_out, returncode=plan_rc, allow_changes=True
        )
        if not valid:
            stderr_note = _scrub_pulumi_diagnostic("plan", plan_err, env_vars)
            reason_clean = _scrub_pulumi_diagnostic("plan", reason, env_vars)
            suffix = f" ({stderr_note})" if stderr_note else ""
            raise RuntimeError(f"{reason_clean}{suffix}")

        return {
            "manifest_path": manifest_path,
            "dry_run": True,
            "plan_summary": json.dumps(summary),
            "exit_code": apply_rc,
        }

    with _pulumi_plan_dir() as (plan_dir, plan_root):
        plan_path = os.path.join(plan_dir, "plan.json")
        pre_rc, pre_out, pre_err, pre_timed_out = _execute_keeper_manifest_raw(
            "plan", manifest_path, env_vars, ["--out", plan_path]
        )
        if pre_timed_out:
            raise RuntimeError("keeper-manifest plan timed out")
        pre_valid, pre_summary, pre_reason = _validate_plan_envelope(
            pre_out, returncode=pre_rc, allow_changes=True
        )
        if not pre_valid:
            stderr_note = _scrub_pulumi_diagnostic("plan", pre_err, env_vars)
            reason_clean = _scrub_pulumi_diagnostic("plan", pre_reason, env_vars)
            suffix = f" ({stderr_note})" if stderr_note else ""
            raise RuntimeError(f"{reason_clean}{suffix}")
        if pre_rc == 0:
            return {
                "manifest_path": manifest_path,
                "dry_run": False,
                "plan_summary": json.dumps(pre_summary),
                "exit_code": 0,
            }

        try:
            pre_payload = json_loads_limited(
                pre_out or "{}",
                max_bytes=_pulumi_max_stdout_bytes(),
                max_depth=_pulumi_max_json_depth(),
                label="pulumi keeper-manifest plan stdout",
                byte_limit_name="KEEPER_MANIFEST_PULUMI_MAX_STDOUT_BYTES",
                depth_limit_name="KEEPER_MANIFEST_PULUMI_MAX_JSON_DEPTH",
            )
        except (json.JSONDecodeError, ValueError, ResourceLimitError) as exc:
            detail = _scrub_pulumi_diagnostic("plan", str(exc), env_vars)
            raise RuntimeError(f"keeper-manifest plan --out stdout invalid: {detail}") from exc

        plan_sha256 = pre_payload.get("plan_sha256") if isinstance(pre_payload, dict) else None
        if not isinstance(plan_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", plan_sha256):
            raise RuntimeError(
                "keeper-manifest plan --out did not return a valid 64-hex plan_sha256"
            )
        if os.name == "nt":
            if plan_root is None:
                raise RuntimeError("temporary plan directory handle is unavailable")
            try:
                _verify_windows_private_plan_file(
                    plan_root,
                    "plan.json",
                    dir_label="temporary plan directory",
                    file_label="keeper-manifest plan --out artifact",
                )
            except FileNotFoundError as exc:
                raise RuntimeError(
                    "keeper-manifest plan --out did not produce the approved plan file"
                ) from exc
            except (OSError, ValueError, RuntimeError) as exc:
                detail = _scrub_pulumi_diagnostic("plan", str(exc), env_vars)
                raise RuntimeError(detail) from exc
        else:
            try:
                plan_stat = os.lstat(plan_path)
            except OSError as exc:
                raise RuntimeError(
                    "keeper-manifest plan --out did not produce the approved plan file"
                ) from exc
            if (
                not stat.S_ISREG(plan_stat.st_mode)
                or (stat.S_IMODE(plan_stat.st_mode) & 0o077) != 0
                or (hasattr(os, "geteuid") and plan_stat.st_uid != os.geteuid())
            ):
                raise RuntimeError(
                    "keeper-manifest plan --out artifact must be a private (0600) regular file"
                )

        extra = [
            "--plan",
            plan_path,
            "--expected-plan-sha256",
            plan_sha256,
            "--auto-approve",
        ]
        apply_rc, apply_out, apply_err, apply_timed_out = _execute_keeper_manifest_raw(
            "apply", manifest_path, env_vars, extra
        )
        if apply_timed_out:
            raise RuntimeError("keeper-manifest apply timed out")
        if apply_rc != 0:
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
        plan_out, returncode=plan_rc, allow_changes=False
    )
    if not valid:
        stderr_note = _scrub_pulumi_diagnostic("plan", plan_err, env_vars)
        reason_clean = _scrub_pulumi_diagnostic("plan", reason, env_vars)
        suffix = f" ({stderr_note})" if stderr_note else ""
        raise RuntimeError(f"{reason_clean}{suffix}")

    return {
        "manifest_path": manifest_path,
        "dry_run": False,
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
