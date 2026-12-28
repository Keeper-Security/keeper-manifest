"""Single-owner subprocess execution boundary.

Separates trusted tool execution (:class:`TrustedToolExec`) from explicit
user-command execution (:class:`UserCommandExec`), both strictly ``shell=False``.
"""

from __future__ import annotations

import math
import os
import stat
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from keeper_manifest.core.boundaries.env_export import validate_export_var_name
from keeper_manifest.core.child_cwd import child_env_for_private_cwd, private_child_cwd
from keeper_manifest.core.safe_subprocess import (
    DEFAULT_SAFE_ENV_KEYS,
    reject_leading_dash,
    resolve_keeper_cli,
    resolve_safe_keeper_executable,
    run_isolated,
)
from keeper_manifest.core.safe_subprocess import (
    resolve_executable as _resolve_executable,
)
from keeper_manifest.core.safe_subprocess import (
    scrubbed_env as _scrubbed_env,
)

_EXEC_TOKEN = object()
_ALLOWED_TRUSTED_ENV_EXTRA: frozenset[str] = frozenset(
    {
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "NO_COLOR",
        "TERM",
        "TZ",
        "KEEPER_MANIFEST_MAX_MANIFEST_BYTES",
        "KEEPER_MANIFEST_MAX_PARSE_DEPTH",
        "KEEPER_MANIFEST_MAX_JSON_BYTES",
        "KEEPER_MANIFEST_MAX_JSON_DEPTH",
    }
)
_ALLOWED_REPO_TOOL_ENV: frozenset[str] = frozenset(
    {
        "PATH",
        "HOME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "NO_COLOR",
        "TZ",
        "GIT_TERMINAL_PROMPT",
        "GIT_CONFIG_NOSYSTEM",
        "GIT_ATTR_NOSYSTEM",
        "SYSTEMROOT",
        "WINDIR",
    }
)
_FORBIDDEN_USER_ENV_EXACT: frozenset[str] = frozenset(
    {
        "BASH_ENV",
        "ENV",
        "IFS",
        "PROMPT_COMMAND",
    }
)
_FORBIDDEN_USER_ENV_PREFIXES: tuple[str, ...] = ("LD_", "DYLD_", "BASH_FUNC_")


def _filter_repo_tool_env(env: Mapping[str, str]) -> dict[str, str]:
    filtered: dict[str, str] = {}
    for raw_key, raw_value in env.items():
        if not isinstance(raw_key, str) or not isinstance(raw_value, str):
            continue
        if "\x00" in raw_key or "\x00" in raw_value:
            continue
        upper = raw_key.upper()
        if upper == "GIT_CONFIG_GLOBAL" and raw_value == os.devnull:
            filtered[raw_key] = raw_value
            continue
        if upper in _ALLOWED_REPO_TOOL_ENV:
            filtered[raw_key] = raw_value
    return filtered


def _validate_user_command_env(env: Mapping[str, str]) -> dict[str, str]:
    validated: dict[str, str] = {}
    for raw_key, raw_value in env.items():
        if not isinstance(raw_key, str) or not isinstance(raw_value, str):
            raise ValueError("UserCommandExec env keys and values must be strings")
        if "\x00" in raw_key or "\x00" in raw_value:
            raise ValueError("UserCommandExec env keys and values must not contain NUL bytes")
        upper = raw_key.upper()
        if upper in _FORBIDDEN_USER_ENV_EXACT or upper.startswith(_FORBIDDEN_USER_ENV_PREFIXES):
            raise ValueError(f"UserCommandExec forbids dangerous environment variable {raw_key!r}")
        validated[raw_key] = raw_value
    return validated


def _validate_trusted_env_extra(env_extra: Mapping[str, str] | None) -> dict[str, str] | None:
    if env_extra is None:
        return None
    validated: dict[str, str] = {}
    for raw_key, raw_value in env_extra.items():
        if not isinstance(raw_key, str) or not isinstance(raw_value, str):
            raise ValueError("env_extra keys and values must be strings")
        checked = validate_export_var_name(raw_key, context="TrustedToolExec env_extra")
        if checked not in _ALLOWED_TRUSTED_ENV_EXTRA:
            raise ValueError(f"env_extra key {checked!r} is not in the TrustedToolExec allowlist")
        if "\x00" in raw_value:
            raise ValueError(f"env_extra value for {checked!r} must not contain NUL bytes")
        validated[checked] = raw_value
    return validated


def _validate_argv(argv: Sequence[str]) -> list[str]:
    if isinstance(argv, (str, bytes)) or not argv:
        raise ValueError("argv must be a non-empty sequence of strings")
    parts = [str(item) for item in argv]
    if not parts[0].strip():
        raise ValueError("executable name must not be empty")
    if any("\x00" in part for part in parts):
        raise ValueError("argv entries must not contain NUL bytes")
    return parts


@dataclass(frozen=True)
class TrustedToolExec:
    """Execute trusted system/Python tools in a private 0700 temp cwd with allowlisted env."""

    timeout: float = 60.0

    def __post_init__(self) -> None:
        if not math.isfinite(self.timeout) or self.timeout <= 0:
            raise ValueError("timeout must be a finite positive number")

    def resolve(self, name: str, *, search_path: str | None = None) -> str:
        return resolve_safe_keeper_executable(
            name,
            search_path=search_path,
            _allow_current_python=True,
        )

    def run(
        self,
        argv: Sequence[str],
        *,
        env_extra: Mapping[str, str] | None = None,
        timeout: float | None = None,
        check: bool = False,
        input_text: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        parts = _validate_argv(argv)
        run_timeout = self.timeout if timeout is None else timeout
        if not math.isfinite(run_timeout) or run_timeout <= 0:
            raise ValueError("timeout must be a finite positive number")
        checked_extra = _validate_trusted_env_extra(env_extra)
        env = child_env_for_private_cwd(_scrubbed_env(extra=checked_extra))
        with private_child_cwd() as tmp_cwd:
            exe = resolve_safe_keeper_executable(
                parts[0],
                cwd=tmp_cwd,
                _allow_current_python=True,
            )
            return subprocess.run(
                [exe, *parts[1:]],
                cwd=tmp_cwd,
                env=env,
                shell=False,
                capture_output=True,
                text=True,
                timeout=run_timeout,
                check=check,
                input=input_text,
            )

    def run_python(
        self,
        args: Sequence[str],
        *,
        env_extra: Mapping[str, str] | None = None,
        timeout: float | None = None,
        check: bool = False,
        input_text: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        """Run the current Python interpreter isolated with ``-I -P``."""
        validated = [str(item) for item in args]
        if any("\x00" in item for item in validated):
            raise ValueError("python args must not contain NUL bytes")
        return self.run(
            [sys.executable, "-I", "-P", *validated],
            env_extra=env_extra,
            timeout=timeout,
            check=check,
            input_text=input_text,
        )


@dataclass(frozen=True)
class ResolvedUserCommand:
    """Unforgeable executable resolved and audited BEFORE secret acquisition."""

    executable: str
    args: tuple[str, ...]
    cwd: str
    _file_id: tuple[int, int] = field(repr=False, compare=False)
    _cwd_id: tuple[int, int] = field(repr=False, compare=False)
    _token: object = field(repr=False, compare=False)

    def __post_init__(self) -> None:
        if self._token is not _EXEC_TOKEN:
            raise TypeError(
                "ResolvedUserCommand must be constructed via UserCommandExec.resolve_and_audit"
            )


class UserCommandExec:
    """Resolve & audit a user command before secrets are acquired, never using a shell."""

    @staticmethod
    def resolve_and_audit(
        argv: Sequence[str],
        *,
        cwd: str | os.PathLike[str] | None = None,
        search_path: str | None = None,
    ) -> ResolvedUserCommand:
        parts = _validate_argv(argv)
        run_cwd = os.fspath(cwd) if cwd is not None else os.getcwd()
        if "\x00" in run_cwd:
            raise ValueError("cwd must not contain NUL bytes")
        cwd_st = os.stat(run_cwd)
        if not stat.S_ISDIR(cwd_st.st_mode):
            raise FileNotFoundError(f"cwd does not exist or is not a directory: {run_cwd!r}")
        executable = _resolve_executable(parts[0], cwd=run_cwd, search_path=search_path)
        exe_st = os.stat(executable)
        if not stat.S_ISREG(exe_st.st_mode):
            raise ValueError(f"resolved executable is not a regular file: {executable!r}")
        return ResolvedUserCommand(
            executable=executable,
            args=tuple(parts[1:]),
            cwd=run_cwd,
            _file_id=(exe_st.st_dev, exe_st.st_ino),
            _cwd_id=(cwd_st.st_dev, cwd_st.st_ino),
            _token=_EXEC_TOKEN,
        )

    @staticmethod
    def run(
        command: ResolvedUserCommand,
        *,
        env: Mapping[str, str],
        stdin: int | None = None,
        stdout: int | None = None,
        stderr: int | None = None,
        timeout: float | None = None,
    ) -> subprocess.CompletedProcess[bytes]:
        if not isinstance(command, ResolvedUserCommand) or command._token is not _EXEC_TOKEN:
            raise TypeError("UserCommandExec.run requires an unforgeable ResolvedUserCommand")
        if timeout is not None and (not math.isfinite(timeout) or timeout <= 0):
            raise ValueError("timeout must be a finite positive number")
        cwd_st = os.stat(command.cwd)
        if not stat.S_ISDIR(cwd_st.st_mode) or (cwd_st.st_dev, cwd_st.st_ino) != command._cwd_id:
            raise PermissionError("command cwd identity changed after resolve_and_audit")
        rechecked = _resolve_executable(command.executable, cwd=command.cwd)
        exe_st = os.stat(rechecked)
        if not stat.S_ISREG(exe_st.st_mode) or (exe_st.st_dev, exe_st.st_ino) != command._file_id:
            raise PermissionError("resolved executable identity changed after resolve_and_audit")
        argv = [rechecked, *command.args]
        if any("\x00" in part for part in argv):
            raise ValueError("command argv entries must not contain NUL bytes")
        safe_env = _validate_user_command_env(env)
        return subprocess.run(
            argv,
            cwd=command.cwd,
            env=safe_env,
            shell=False,
            stdin=stdin,
            stdout=stdout,
            stderr=stderr,
            timeout=timeout,
            check=False,
        )


@dataclass(frozen=True)
class RepoToolExec:
    """Execute a verified system tool (e.g. ``git``) anchored to a repository cwd.

    Always uses ``shell=False``, resolves the executable outside the repo cwd via
    :func:`resolve_safe_keeper_executable`, and optionally caps stdout bytes using
    an unlinked temporary file.
    """

    timeout: float = 30.0

    def run_bytes_bounded(
        self,
        argv: Sequence[str],
        *,
        cwd: str | os.PathLike[str] | None = None,
        env: Mapping[str, str],
        max_stdout_bytes: int | None = None,
    ) -> tuple[int, bytes, bytes]:
        import tempfile

        parts = _validate_argv(argv)
        if not math.isfinite(self.timeout) or self.timeout <= 0:
            raise ValueError("timeout must be a finite positive number")
        cwd_str = os.fspath(cwd) if cwd is not None else None
        exe = resolve_safe_keeper_executable(parts[0], cwd=cwd_str)
        cmd = [exe, *parts[1:]]
        safe_env = _filter_repo_tool_env(env)
        if max_stdout_bytes is None:
            proc = subprocess.run(
                cmd,
                cwd=cwd_str,
                env=safe_env,
                shell=False,
                capture_output=True,
                text=False,
                timeout=self.timeout,
                check=False,
            )
            return proc.returncode, proc.stdout or b"", proc.stderr or b""
        if max_stdout_bytes <= 0:
            raise ValueError("max_stdout_bytes must be positive")
        with tempfile.TemporaryFile(mode="w+b") as stdout_file:
            proc = subprocess.run(
                cmd,
                cwd=cwd_str,
                env=safe_env,
                shell=False,
                stdout=stdout_file,
                stderr=subprocess.PIPE,
                text=False,
                timeout=self.timeout,
                check=False,
            )
            stdout_file.seek(0)
            raw_stdout = stdout_file.read(max_stdout_bytes + 1)
            if len(raw_stdout) > max_stdout_bytes:
                raise ValueError(f"tool stdout exceeded {max_stdout_bytes} bytes")
            return proc.returncode, raw_stdout, proc.stderr or b""


def _decode_completed_output(
    result: subprocess.CompletedProcess[Any],
    stdout_file: Any,
    stderr_file: Any,
    *,
    argv: list[str],
    max_output_bytes: int,
    decode_fn: Callable[..., str],
    limit_error_cls: type[Exception],
) -> subprocess.CompletedProcess[str]:
    stdout_file.flush()
    stderr_file.flush()
    raw_out = getattr(result, "stdout", None)
    if stdout_file.tell() == 0 and isinstance(raw_out, str):
        out_str = raw_out
    elif stdout_file.tell() == 0 and isinstance(raw_out, bytes):
        if len(raw_out) > max_output_bytes:
            raise limit_error_cls(f"MCP CLI stdout exceeded {max_output_bytes} bytes")
        out_str = raw_out.decode("utf-8", errors="replace")
    else:
        out_str = decode_fn(stdout_file, max_bytes=max_output_bytes, label="stdout")
    raw_err = getattr(result, "stderr", None)
    if stderr_file.tell() == 0 and isinstance(raw_err, str):
        err_str = raw_err
    elif stderr_file.tell() == 0 and isinstance(raw_err, bytes):
        if len(raw_err) > max_output_bytes:
            raise limit_error_cls(f"MCP CLI stderr exceeded {max_output_bytes} bytes")
        err_str = raw_err.decode("utf-8", errors="replace")
    else:
        err_str = decode_fn(stderr_file, max_bytes=max_output_bytes, label="stderr")
    if len(out_str.encode("utf-8")) > max_output_bytes:
        raise limit_error_cls(f"MCP CLI stdout exceeded {max_output_bytes} bytes")
    if len(err_str.encode("utf-8")) > max_output_bytes:
        raise limit_error_cls(f"MCP CLI stderr exceeded {max_output_bytes} bytes")
    return subprocess.CompletedProcess(argv, result.returncode, out_str, err_str)


def run_bounded_subprocess(
    argv: Sequence[str],
    *,
    cwd: str,
    env: Mapping[str, str],
    timeout: float,
    max_output_bytes: int,
    decode_fn: Callable[..., str],
    limit_error_cls: type[Exception],
    input_bytes: bytes | None = None,
    run_override: Callable[..., subprocess.CompletedProcess[Any]] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run a child command via ``subprocess.run`` with temp-file stdout/stderr bounds."""
    import tempfile

    parts = _validate_argv(argv)
    if not math.isfinite(timeout) or timeout <= 0:
        raise limit_error_cls("MCP subprocess timeout must be a positive finite number")
    if isinstance(max_output_bytes, bool) or max_output_bytes <= 0:
        raise limit_error_cls("MCP max_output_bytes must be a positive integer")

    with tempfile.TemporaryFile() as stdout_file, tempfile.TemporaryFile() as stderr_file:
        run_kwargs: dict[str, Any] = {
            "stdout": stdout_file,
            "stderr": stderr_file,
            "cwd": cwd,
            "env": dict(env),
            "timeout": timeout,
            "check": False,
        }
        if input_bytes is not None:
            run_kwargs["input"] = input_bytes
            run_kwargs["stdin"] = None
        else:
            run_kwargs["stdin"] = subprocess.DEVNULL
        if run_override is not None:
            result = run_override(parts, **run_kwargs)
        else:
            run_kwargs["shell"] = False
            result = subprocess.run(parts, **run_kwargs)
        return _decode_completed_output(
            result,
            stdout_file,
            stderr_file,
            argv=parts,
            max_output_bytes=max_output_bytes,
            decode_fn=decode_fn,
            limit_error_cls=limit_error_cls,
        )


def run_bounded_popen_with_drain(
    argv: Sequence[str],
    *,
    cwd: str,
    env: Mapping[str, str],
    timeout: float,
    max_output_bytes: int,
    cancel_event: object | None,
    drain_fn: Callable[..., None],
    terminate_fn: Callable[[subprocess.Popen[bytes]], None],
    decode_fn: Callable[..., str],
    limit_error_cls: type[Exception],
    run_override: Callable[..., subprocess.CompletedProcess[Any]] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run a child command with bounded temp-file stdout/stderr, pipe draining, and cancellation."""
    import asyncio
    import tempfile
    import time

    parts = _validate_argv(argv)
    if not math.isfinite(timeout) or timeout <= 0:
        raise limit_error_cls("MCP subprocess timeout must be a positive finite number")
    if isinstance(max_output_bytes, bool) or max_output_bytes <= 0:
        raise limit_error_cls("MCP max_output_bytes must be a positive integer")

    with tempfile.TemporaryFile() as stdout_file, tempfile.TemporaryFile() as stderr_file:
        if run_override is not None:
            result = run_override(
                parts,
                stdout=stdout_file,
                stderr=stderr_file,
                stdin=subprocess.DEVNULL,
                cwd=cwd,
                env=dict(env),
                timeout=timeout,
                check=False,
            )
            return _decode_completed_output(
                result,
                stdout_file,
                stderr_file,
                argv=parts,
                max_output_bytes=max_output_bytes,
                decode_fn=decode_fn,
                limit_error_cls=limit_error_cls,
            )

        creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if os.name == "nt" else 0
        start_new_session = os.name != "nt"
        proc = subprocess.Popen(
            parts,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=cwd,
            env=dict(env),
            shell=False,
            text=False,
            creationflags=creationflags,
            start_new_session=start_new_session,
        )
        try:
            assert proc.stdout is not None
            assert proc.stderr is not None
            deadline = time.monotonic() + timeout
            drain_fn(
                proc,
                stdout_file,
                stderr_file,
                deadline=deadline,
                eff_timeout=timeout,
                eff_max_bytes=max_output_bytes,
                eff_cancel=cancel_event,
            )
            while True:
                if cancel_event is not None and cancel_event.is_set():  # type: ignore[attr-defined]
                    terminate_fn(proc)
                    raise asyncio.CancelledError()
                remaining_wait = deadline - time.monotonic()
                if remaining_wait <= 0:
                    terminate_fn(proc)
                    raise TimeoutError(f"MCP CLI timed out after {timeout:g}s")
                try:
                    proc.wait(timeout=min(0.02, remaining_wait))
                    break
                except subprocess.TimeoutExpired:
                    continue
            out_text = decode_fn(stdout_file, max_bytes=max_output_bytes, label="stdout")
            err_text = decode_fn(stderr_file, max_bytes=max_output_bytes, label="stderr")
            return subprocess.CompletedProcess(parts, proc.returncode, out_text, err_text)
        finally:
            for pipe in (proc.stdout, proc.stderr):
                if pipe is not None:
                    try:
                        pipe.close()
                    except OSError:
                        pass
            if proc.poll() is None:
                terminate_fn(proc)


def execvpe_replace(
    executable: str,
    argv: Sequence[str],
    env: Mapping[str, str],
) -> None:
    """Replace the current process image via ``os.execvpe`` after validating argv/env."""
    parts = _validate_argv(argv)
    if "\x00" in executable or not executable.strip():
        raise ValueError("executable path must be non-empty and free of NUL bytes")
    safe_env = _validate_user_command_env(env)
    os.execvpe(executable, parts, safe_env)  # nosec B606 -- validated argv/env exec without shell


__all__ = [
    "DEFAULT_SAFE_ENV_KEYS",
    "RepoToolExec",
    "ResolvedUserCommand",
    "TrustedToolExec",
    "UserCommandExec",
    "execvpe_replace",
    "reject_leading_dash",
    "resolve_keeper_cli",
    "resolve_safe_keeper_executable",
    "run_bounded_popen_with_drain",
    "run_bounded_subprocess",
    "run_isolated",
]
