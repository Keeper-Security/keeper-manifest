"""LangChain tool wrappers for the Keeper Manifest declarative PAM SDK."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from keeper_manifest.core.boundaries.exec import UserCommandExec, resolve_safe_keeper_executable
from keeper_manifest.core.child_cwd import child_env_for_private_cwd, private_child_cwd
from keeper_manifest.core.redact import redact
from keeper_manifest.core.resource_limits import (
    ResourceLimitError,
    json_loads_limited,
    positive_int_env,
)

_SAFE_MANIFEST_EXTENSIONS = frozenset({".yaml", ".yml", ".json"})

_KEEPER_MANIFEST_SUBPROCESS_TIMEOUT_SECONDS = 120

try:
    from langchain.tools import BaseTool
    from pydantic import BaseModel, Field

    _LANGCHAIN_AVAILABLE = True
except ImportError:
    _LANGCHAIN_AVAILABLE = False
    BaseTool = object
    BaseModel = object  # type: ignore[assignment,misc]

    def Field(*args: Any, **kwargs: Any) -> Any:  # type: ignore[no-redef]
        return None


def _require_langchain() -> None:
    if not _LANGCHAIN_AVAILABLE:
        raise ImportError("langchain is not installed. Run: pip install langchain langchain-core")


def _workspace_root() -> Path:
    """Return the directory that manifest paths are confined to."""
    configured = os.environ.get("KEEPER_MANIFEST_WORKSPACE_ROOT")
    return Path(os.path.realpath(configured or os.getcwd()))


def _validate_manifest_path(manifest_path: str) -> str:
    """Reject paths that are not existing manifest files inside the workspace.

    Security gates:
    - Must reference an existing regular file (no directories)
    - Extension must be .yaml / .yml / .json (blocks accidental /etc/passwd reads)
    - Must resolve inside ``KEEPER_MANIFEST_WORKSPACE_ROOT`` (default: cwd)
    - Resolved absolute path is returned so callers see the canonical form.

    ``manifest_path`` is a model-supplied tool argument, so under a prompt-injection
    threat model it is fully attacker-controlled. The CLI's own cwd handling is not a
    containment boundary, so this must fence the path itself -- the sibling MCP
    surface does the same via ``resolve_safe_manifest_path``.
    """
    path = Path(os.path.realpath(manifest_path))
    if path.suffix.lower() not in _SAFE_MANIFEST_EXTENSIONS:
        raise ValueError(
            f"manifest_path must have a .yaml / .yml / .json extension; got {path.suffix!r}"
        )
    workspace = _workspace_root()
    try:
        path.relative_to(workspace)
    except ValueError as exc:
        raise ValueError(f"manifest_path escapes the workspace root {str(workspace)!r}") from exc
    if not path.exists():
        raise FileNotFoundError(f"manifest not found: {path}")
    if not path.is_file():
        raise ValueError(f"manifest_path must be a regular file, not a directory: {path}")
    return str(path)


_SAFE_ENV_EXACT = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "TMPDIR",
        "TEMP",
        "TMP",
        "LANG",
        "TERM",
        "VIRTUAL_ENV",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
        "APPDATA",
        "LOCALAPPDATA",
        "PROGRAMDATA",
        "KEEPER_MANIFEST_WORKSPACE_ROOT",
    }
)
_SAFE_ENV_PREFIXES = ("LC_", "KEEPER_", "KSM_")
_BLOCKED_ENV_EXACT = frozenset({"KEEPER_MANIFEST_LOGIN_HELPER"})


def _safe_path_value(raw_path: str | None) -> str:
    entries = [
        entry
        for entry in (raw_path or "").split(os.pathsep)
        if entry and entry != "." and os.path.isabs(entry)
    ]
    return os.pathsep.join(entries)


def _sanitized_env() -> dict[str, str]:
    """Return a minimal environment without unrelated host secrets or loader/TLS overrides."""
    env = {
        key: value
        for key, value in os.environ.items()
        if key.upper() not in _BLOCKED_ENV_EXACT
        and (
            key.upper() in _SAFE_ENV_EXACT
            or any(key.upper().startswith(prefix) for prefix in _SAFE_ENV_PREFIXES)
        )
    }
    if "PATH" in env:
        cleaned_path = _safe_path_value(env["PATH"])
        if cleaned_path:
            env["PATH"] = cleaned_path
        else:
            env.pop("PATH", None)
    return child_env_for_private_cwd(env)


def _resolve_km_bin() -> str:
    return resolve_safe_keeper_executable("keeper-manifest")


_MAX_SUBPROCESS_OUTPUT_BYTES = 2 * 1024 * 1024


def _run_km_cmd(argv: list[str], *, cwd: str) -> tuple[int, str, str]:
    """Run ``keeper-manifest`` through ``UserCommandExec`` with bounded output capture."""
    with (
        tempfile.TemporaryFile(mode="w+b") as stdout_file,
        tempfile.TemporaryFile(mode="w+b") as stderr_file,
    ):
        resolved = UserCommandExec.resolve_and_audit(argv, cwd=cwd)
        result = UserCommandExec.run(
            resolved,
            env=_sanitized_env(),
            stdin=subprocess.DEVNULL,
            stdout=stdout_file.fileno(),
            stderr=stderr_file.fileno(),
            timeout=_KEEPER_MANIFEST_SUBPROCESS_TIMEOUT_SECONDS,
        )
        stdout_file.seek(0)
        stderr_file.seek(0)
        out_text = stdout_file.read(_MAX_SUBPROCESS_OUTPUT_BYTES).decode("utf-8", errors="replace")
        err_text = stderr_file.read(_MAX_SUBPROCESS_OUTPUT_BYTES).decode("utf-8", errors="replace")
    return result.returncode, out_text, err_text


def _safe_output(value: str | None) -> str:
    """Redact child stdout/stderr before it is returned to the model.

    Validation and plan errors quote offending manifest field values, so raw child
    output can carry plaintext credentials straight into the LLM context (and on to
    the model provider). The MCP tools redact for exactly this reason.
    """
    text = (value or "").strip()
    if not text:
        return ""
    redacted = redact(text)
    return redacted if isinstance(redacted, str) else str(redacted)


class _KeeperManifestRunInput(BaseModel):
    manifest_path: str = Field(description="Path to Keeper Manifest manifest YAML/JSON file")


class KeeperManifestValidateTool(BaseTool):
    """Validate a Keeper Manifest manifest (schema + references, offline)."""

    name: str = "keeper_manifest_validate"
    description: str = (
        "Validate a Keeper Manifest manifest for schema correctness and reference integrity. "
        "Returns 'ok' or error details. Does not require Keeper credentials. "
        "Use before plan or apply."
    )
    args_schema: type[BaseModel] = _KeeperManifestRunInput

    def _run(self, manifest_path: str) -> str:
        _require_langchain()
        try:
            safe_path = _validate_manifest_path(manifest_path)
        except (ValueError, FileNotFoundError) as exc:
            return f"INVALID: {exc}"
        try:
            keeper_exe = _resolve_km_bin()
            with private_child_cwd() as cwd:
                returncode, stdout_text, stderr_text = _run_km_cmd(
                    [keeper_exe, "validate", safe_path], cwd=cwd
                )
        except (FileNotFoundError, ValueError) as exc:
            return f"INVALID: {exc}"
        except subprocess.TimeoutExpired:
            return f"INVALID: keeper-manifest validate timed out after {_KEEPER_MANIFEST_SUBPROCESS_TIMEOUT_SECONDS}s"
        if returncode == 0:
            return f"VALID: {_safe_output(stdout_text)}"
        return (
            f"INVALID (exit {returncode}): {_safe_output(stderr_text) or _safe_output(stdout_text)}"
        )

    async def _arun(self, manifest_path: str) -> str:
        return self._run(manifest_path)


class KeeperManifestPlanTool(BaseTool):
    """Compute a plan (diff) for a Keeper Manifest manifest against the live Keeper tenant."""

    name: str = "keeper_manifest_plan"
    description: str = (
        "Compute a declarative plan showing what changes Keeper Manifest would make to the Keeper tenant. "
        "Returns JSON with create/update/delete/conflict/noop counts and per-resource change details. "
        "Exit 0 = no changes. Exit 2 = changes present (not an error). "
        "Requires KEEPER_EMAIL, KEEPER_PASSWORD, KEEPER_TOTP_SECRET env vars for live runs."
    )
    args_schema: type[BaseModel] = _KeeperManifestRunInput

    def _run(self, manifest_path: str) -> str:
        _require_langchain()
        try:
            safe_path = _validate_manifest_path(manifest_path)
        except (ValueError, FileNotFoundError) as exc:
            return f"PLAN ERROR: {exc}"
        try:
            keeper_exe = _resolve_km_bin()
            with private_child_cwd() as cwd:
                returncode, stdout_text, stderr_text = _run_km_cmd(
                    [keeper_exe, "plan", safe_path, "--json"], cwd=cwd
                )
        except (FileNotFoundError, ValueError) as exc:
            return f"PLAN ERROR: {exc}"
        except subprocess.TimeoutExpired:
            return f"PLAN ERROR: keeper-manifest plan timed out after {_KEEPER_MANIFEST_SUBPROCESS_TIMEOUT_SECONDS}s"
        if returncode in (0, 2):
            try:
                data = json_loads_limited(
                    stdout_text,
                    max_bytes=positive_int_env(
                        "KEEPER_MANIFEST_MAX_PLAN_JSON_BYTES", 10 * 1024 * 1024
                    ),
                    max_depth=positive_int_env("KEEPER_MANIFEST_MAX_PARSE_DEPTH", 64),
                    label="keeper-manifest plan JSON",
                    byte_limit_name="KEEPER_MANIFEST_MAX_PLAN_JSON_BYTES",
                    depth_limit_name="KEEPER_MANIFEST_MAX_PARSE_DEPTH",
                )
            except (ResourceLimitError, json.JSONDecodeError, ValueError):
                return f"PLAN ERROR (exit {returncode}): invalid plan JSON"
            if not isinstance(data, dict) or not isinstance(data.get("summary"), dict):
                return f"PLAN ERROR (exit {returncode}): plan JSON missing summary object"
            summary = data["summary"]
            return (
                f"PLAN OK (exit {returncode}): "
                f"create={summary.get('create', 0)} "
                f"update={summary.get('update', 0)} "
                f"delete={summary.get('delete', 0)} "
                f"conflict={summary.get('conflict', 0)} "
                f"noop={summary.get('noop', 0)}"
            )
        return f"PLAN ERROR (exit {returncode}): {_safe_output(stderr_text)}"

    async def _arun(self, manifest_path: str) -> str:
        return self._run(manifest_path)


class _KeeperManifestApplyInput(BaseModel):
    manifest_path: str = Field(description="Path to Keeper Manifest manifest YAML/JSON file")
    dry_run: bool = Field(
        default=True,
        description=(
            "If True (default), simulate apply without making changes. "
            "Set to False only after reviewing the plan output and confirming the intent."
        ),
    )


class KeeperManifestApplyTool(BaseTool):
    """Apply a Keeper Manifest manifest to the live Keeper tenant.

    SECURITY: dry_run defaults to True. Pass dry_run=False only when the
    operator has explicitly reviewed the plan and confirmed the apply intent.
    The tool validates the manifest path (must be an existing .yaml/.yml/.json
    file) before invoking the CLI.
    """

    name: str = "keeper_manifest_apply"
    description: str = (
        "Apply a Keeper Manifest manifest to the live Keeper tenant (create/update resources). "
        "ALWAYS validate and plan first. dry_run defaults to True (safe simulation). "
        "Set dry_run=False only after explicit operator confirmation. "
        "Requires KEEPER_EMAIL, KEEPER_PASSWORD, KEEPER_TOTP_SECRET env vars."
    )
    args_schema: type[BaseModel] = _KeeperManifestApplyInput

    def _run(self, manifest_path: str, dry_run: bool = True) -> str:
        _require_langchain()
        if not dry_run:
            return (
                "APPLY BLOCKED: LangChain tools cannot perform live Keeper mutations. "
                "Use the reviewed CLI apply workflow with an explicit operator acknowledgement."
            )
        try:
            safe_path = _validate_manifest_path(manifest_path)
        except (ValueError, FileNotFoundError) as exc:
            return f"APPLY ERROR: {exc}"
        try:
            keeper_exe = _resolve_km_bin()
            cmd = [keeper_exe, "apply", safe_path, "--dry-run"]
            with private_child_cwd() as cwd:
                returncode, stdout_text, stderr_text = _run_km_cmd(cmd, cwd=cwd)
        except (FileNotFoundError, ValueError) as exc:
            return f"APPLY ERROR: {exc}"
        except subprocess.TimeoutExpired:
            return f"APPLY ERROR: keeper-manifest apply timed out after {_KEEPER_MANIFEST_SUBPROCESS_TIMEOUT_SECONDS}s"
        if returncode == 0:
            dry_label = " (DRY RUN)" if dry_run else ""
            return f"APPLIED{dry_label} (exit 0): {_safe_output(stdout_text)}"
        return f"APPLY ERROR (exit {returncode}): {_safe_output(stderr_text)}"

    async def _arun(self, manifest_path: str, dry_run: bool = True) -> str:
        return self._run(manifest_path, dry_run)


def get_keeper_manifest_tools() -> list[BaseTool]:
    """Return all Keeper Manifest LangChain tools. Import langchain first."""
    _require_langchain()
    return [KeeperManifestValidateTool(), KeeperManifestPlanTool(), KeeperManifestApplyTool()]
