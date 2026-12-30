"""Single-owner subprocess execution boundary.

Separates trusted tool execution (:class:`TrustedToolExec`) from explicit
user-command execution (:class:`UserCommandExec`), both strictly ``shell=False``.
"""

from __future__ import annotations

import ctypes
import inspect
import math
import os
import stat
import subprocess
import sys
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from keeper_manifest.core.boundaries.env_export import validate_export_var_name
from keeper_manifest.core.child_cwd import child_env_for_private_cwd, private_child_cwd
from keeper_manifest.core.safe_subprocess import (
    COMMANDER_TOP_LEVEL_BOOL_FLAGS,
    COMMANDER_TOP_LEVEL_FLAGS,
    COMMANDER_TOP_LEVEL_VALUE_FLAGS,
    DEFAULT_SAFE_ENV_KEYS,
    _check_windows_executable_trust,
    build_safe_commander_argv,
    is_symlink_or_junction,
    reject_leading_dash,
    resolve_keeper_cli,
    resolve_safe_keeper_executable,
    run_isolated,
    trusted_system_path_dirs,
    validate_commander_subcommand_argv,
)
from keeper_manifest.core.safe_subprocess import (
    resolve_executable as _resolve_executable,
)
from keeper_manifest.core.safe_subprocess import (
    scrubbed_env as _scrubbed_env,
)

_STDLIB_SUBPROCESS_RUN = subprocess.run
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
        if os.name == "nt" and timeout is not None and subprocess.run is _STDLIB_SUBPROCESS_RUN:
            return _run_with_windows_job_object(
                argv,
                cwd=command.cwd,
                env=safe_env,
                stdin=stdin,
                stdout=stdout,
                stderr=stderr,
                timeout=timeout,
            )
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


_CREATE_NEW_PROCESS_GROUP = 0x00000200
_CREATE_SUSPENDED = 0x00000004
_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS = 9
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
_PROCESS_TERMINATE = 0x0001
_PROCESS_SET_QUOTA = 0x0100
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_TH32CS_SNAPTHREAD = 0x00000004
_THREAD_SUSPEND_RESUME = 0x0002
_STILL_ACTIVE = 259
_RESUME_THREAD_FAILED = 0xFFFFFFFF


class _LARGE_INTEGER(ctypes.Structure):
    _fields_ = [("QuadPart", ctypes.c_int64)]


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", _LARGE_INTEGER),
        ("PerJobUserTimeLimit", _LARGE_INTEGER),
        ("LimitFlags", ctypes.c_uint32),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_uint32),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_uint32),
        ("SchedulingClass", ctypes.c_uint32),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class _THREADENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize", ctypes.c_uint32),
        ("cntUsage", ctypes.c_uint32),
        ("th32ThreadID", ctypes.c_uint32),
        ("th32OwnerProcessID", ctypes.c_uint32),
        ("tpBasePri", ctypes.c_int32),
        ("tpDeltaPri", ctypes.c_int32),
        ("dwFlags", ctypes.c_uint32),
    ]


def _invalid_win_handle_value() -> int | None:
    return ctypes.c_void_p(-1).value


def _is_valid_win_handle(handle: Any) -> bool:
    if handle is None:
        return False
    invalid = _invalid_win_handle_value()
    try:
        value = int(handle)
    except (TypeError, ValueError):
        return False
    return value != 0 and value != invalid


def _configure_kernel32(kernel32: Any) -> Any:
    """Bind explicit Win32 argtypes and restypes so 64-bit handles are never truncated."""
    kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
    kernel32.CreateJobObjectW.restype = ctypes.c_void_p
    kernel32.SetInformationJobObject.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_uint32,
    ]
    kernel32.SetInformationJobObject.restype = ctypes.c_int
    kernel32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    kernel32.AssignProcessToJobObject.restype = ctypes.c_int
    kernel32.TerminateJobObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    kernel32.TerminateJobObject.restype = ctypes.c_int
    kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    kernel32.OpenProcess.restype = ctypes.c_void_p
    kernel32.CreateToolhelp32Snapshot.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
    kernel32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    kernel32.Thread32First.argtypes = [ctypes.c_void_p, ctypes.POINTER(_THREADENTRY32)]
    kernel32.Thread32First.restype = ctypes.c_int
    kernel32.Thread32Next.argtypes = [ctypes.c_void_p, ctypes.POINTER(_THREADENTRY32)]
    kernel32.Thread32Next.restype = ctypes.c_int
    kernel32.OpenThread.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    kernel32.OpenThread.restype = ctypes.c_void_p
    kernel32.ResumeThread.argtypes = [ctypes.c_void_p]
    kernel32.ResumeThread.restype = ctypes.c_uint32
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_int
    kernel32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
    kernel32.GetExitCodeProcess.restype = ctypes.c_int
    return kernel32


def _load_win32_kernel32() -> Any:
    return _configure_kernel32(ctypes.WinDLL("kernel32", use_last_error=True))  # type: ignore[attr-defined]


def _win32_last_error() -> int:
    return int(ctypes.get_last_error())  # type: ignore[attr-defined]


def _win32_process_is_alive(pid: int, *, kernel32: Any | None = None) -> bool:
    """Return True if *pid* is currently active on Windows."""
    if pid <= 0:
        return False
    k32 = _load_win32_kernel32() if kernel32 is None else kernel32
    h_proc = k32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not _is_valid_win_handle(h_proc):
        return False
    try:
        exit_code = ctypes.c_uint32(0)
        if not k32.GetExitCodeProcess(h_proc, ctypes.byref(exit_code)):
            return True
        return int(exit_code.value) == _STILL_ACTIVE
    finally:
        k32.CloseHandle(h_proc)


class _WindowsJobObject:
    """Owns a Win32 Job Object configured with ``JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE``."""

    def __init__(self, *, kernel32: Any | None = None) -> None:
        self._k32 = _load_win32_kernel32() if kernel32 is None else kernel32
        self._lock = threading.Lock()
        job = self._k32.CreateJobObjectW(None, None)
        if not _is_valid_win_handle(job):
            raise OSError(_win32_last_error(), "CreateJobObjectW failed")
        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        # Do not set JOB_OBJECT_LIMIT_BREAKAWAY_OK so descendants stay contained.
        info.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok = self._k32.SetInformationJobObject(
            job,
            _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            err = _win32_last_error()
            self._k32.CloseHandle(job)
            raise OSError(err, "SetInformationJobObject failed")
        self._handle: int | None = int(job)

    def assign_process(self, pid: int) -> None:
        with self._lock:
            job = self._handle
        if job is None:
            raise OSError("Windows Job Object handle is closed")
        h_proc = self._k32.OpenProcess(_PROCESS_SET_QUOTA | _PROCESS_TERMINATE, False, pid)
        if not _is_valid_win_handle(h_proc):
            raise OSError(_win32_last_error(), f"OpenProcess({pid}) failed")
        try:
            if not self._k32.AssignProcessToJobObject(job, h_proc):
                raise OSError(_win32_last_error(), f"AssignProcessToJobObject({pid}) failed")
        finally:
            self._k32.CloseHandle(h_proc)

    def resume_process_threads(self, pid: int) -> int:
        """Resume suspended threads for *pid* via toolhelp snapshot (Popen closes thread handle)."""
        h_snap = self._k32.CreateToolhelp32Snapshot(_TH32CS_SNAPTHREAD, 0)
        if not _is_valid_win_handle(h_snap):
            raise OSError(_win32_last_error(), f"CreateToolhelp32Snapshot failed for pid {pid}")
        resumed = 0
        last_err = 0
        try:
            entry = _THREADENTRY32()
            entry.dwSize = ctypes.sizeof(_THREADENTRY32)
            has_entry = bool(self._k32.Thread32First(h_snap, ctypes.byref(entry)))
            while has_entry:
                if int(entry.th32OwnerProcessID) == pid:
                    h_thread = self._k32.OpenThread(
                        _THREAD_SUSPEND_RESUME,
                        False,
                        int(entry.th32ThreadID),
                    )
                    if _is_valid_win_handle(h_thread):
                        try:
                            prev_count = int(self._k32.ResumeThread(h_thread))
                            if prev_count == _RESUME_THREAD_FAILED:
                                last_err = _win32_last_error()
                            else:
                                resumed += 1
                        finally:
                            self._k32.CloseHandle(h_thread)
                    else:
                        last_err = _win32_last_error()
                entry.dwSize = ctypes.sizeof(_THREADENTRY32)
                has_entry = bool(self._k32.Thread32Next(h_snap, ctypes.byref(entry)))
        finally:
            self._k32.CloseHandle(h_snap)
        if resumed == 0:
            raise OSError(last_err, f"Failed to resume suspended process {pid}")
        return resumed

    def terminate(self, exit_code: int = 1) -> bool:
        """Atomically terminate all processes in the job and close the job handle."""
        with self._lock:
            job = self._handle
            self._handle = None
        if job is None:
            return True
        ok = False
        try:
            ok = bool(self._k32.TerminateJobObject(job, exit_code))
        finally:
            self._k32.CloseHandle(job)
        return ok

    def close(self) -> None:
        """Close the job handle; KILL_ON_JOB_CLOSE tears down any surviving descendants."""
        with self._lock:
            job = self._handle
            self._handle = None
        if job is not None:
            self._k32.CloseHandle(job)


def _terminate_windows_job_and_reap(
    job: _WindowsJobObject,
    proc: subprocess.Popen[bytes],
) -> None:
    """Terminate the job object, fall back to ``proc.kill()`` if needed, and reap *proc*."""
    job_ok = False
    try:
        job_ok = job.terminate(1)
    except OSError:
        job_ok = False
    if not job_ok and proc.poll() is None:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=1.0)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            pass
    except OSError:
        pass


def _resolve_windows_taskkill() -> str | None:
    """Resolve ``taskkill.exe`` strictly from trusted Windows OS system dirs (never PATH/env)."""
    from pathlib import Path  # noqa: PLC0415

    for raw_dir in trusted_system_path_dirs():
        if not raw_dir:
            continue
        dir_path = Path(raw_dir)
        candidate = dir_path / "taskkill.exe"
        try:
            if is_symlink_or_junction(dir_path) or is_symlink_or_junction(candidate):
                continue
            if not candidate.is_file():
                continue
            _check_windows_executable_trust(
                "taskkill.exe",
                str(candidate),
                treat_drive_root_as_ancestor=True,
            )
            return str(candidate)
        except (OSError, FileNotFoundError):
            continue
    return None


def _taskkill_process_tree(pid: int) -> bool:
    """Best-effort Windows process-tree termination fallback via ``taskkill.exe /T /F``."""
    if pid <= 0:
        return False
    taskkill_exe = _resolve_windows_taskkill()
    if taskkill_exe is None:
        return False
    try:
        proc = _STDLIB_SUBPROCESS_RUN(
            [taskkill_exe, "/PID", str(int(pid)), "/T", "/F"],
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5.0,
            check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _run_with_windows_job_object(
    argv: list[str],
    *,
    cwd: str,
    env: dict[str, str],
    stdin: int | None,
    stdout: int | None,
    stderr: int | None,
    timeout: float,
) -> subprocess.CompletedProcess[bytes]:
    """Run *argv* on Windows inside a kill-on-close Job Object with ``taskkill /T /F`` fallback."""
    new_group = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", _CREATE_NEW_PROCESS_GROUP)
    try:
        job: _WindowsJobObject | None = _WindowsJobObject()
    except OSError:
        job = None

    if job is None:
        proc = subprocess.Popen(
            argv,
            cwd=cwd,
            env=env,
            shell=False,
            stdin=stdin,
            stdout=stdout,
            stderr=stderr,
            creationflags=new_group,
        )
        try:
            rc = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            _taskkill_process_tree(proc.pid)
            if proc.poll() is None:
                try:
                    proc.kill()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=1.0)
                except (OSError, subprocess.TimeoutExpired):
                    pass
            raise subprocess.TimeoutExpired(argv, timeout) from None
        return subprocess.CompletedProcess(argv, rc, None, None)

    try:
        proc = subprocess.Popen(
            argv,
            cwd=cwd,
            env=env,
            shell=False,
            stdin=stdin,
            stdout=stdout,
            stderr=stderr,
            creationflags=new_group | _CREATE_SUSPENDED,
        )
    except BaseException:
        job.close()
        raise

    assigned = False
    try:
        job.assign_process(proc.pid)
        assigned = True
        job.resume_process_threads(proc.pid)
    except BaseException:
        if assigned:
            _terminate_windows_job_and_reap(job, proc)
        else:
            job.close()
            try:
                proc.kill()
            except OSError:
                pass
            try:
                proc.wait(timeout=1.0)
            except (OSError, subprocess.TimeoutExpired):
                pass
        raise

    try:
        rc = proc.wait(timeout=timeout)
        return subprocess.CompletedProcess(argv, rc, None, None)
    except subprocess.TimeoutExpired:
        _terminate_windows_job_and_reap(job, proc)
        if _win32_process_is_alive(proc.pid):
            _taskkill_process_tree(proc.pid)
            try:
                proc.kill()
            except OSError:
                pass
            try:
                proc.wait(timeout=1.0)
            except (OSError, subprocess.TimeoutExpired):
                pass
        raise subprocess.TimeoutExpired(argv, timeout) from None
    finally:
        job.close()


def _safe_close_pipes(
    proc: subprocess.Popen[bytes],
    *,
    skip_pipes: set[Any] | None = None,
) -> None:
    for pipe in (proc.stdout, proc.stderr):
        if pipe is None:
            continue
        if skip_pipes is not None and pipe in skip_pipes:
            continue
        try:
            pipe.close()
        except OSError:
            pass


def _call_drain_fn(
    drain_fn: Callable[..., None],
    proc: subprocess.Popen[bytes],
    stdout_file: Any,
    stderr_file: Any,
    *,
    deadline: float,
    eff_timeout: float,
    eff_max_bytes: int,
    eff_cancel: object | None,
    terminate_fn: Callable[[subprocess.Popen[bytes]], None],
    stuck_pipes: set[Any],
) -> None:
    drain_kwargs: dict[str, Any] = {
        "deadline": deadline,
        "eff_timeout": eff_timeout,
        "eff_max_bytes": eff_max_bytes,
        "eff_cancel": eff_cancel,
    }
    try:
        params = inspect.signature(drain_fn).parameters
        has_var_kw = any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())
        if has_var_kw or "terminate_fn" in params:
            drain_kwargs["terminate_fn"] = terminate_fn
        if has_var_kw or "stuck_pipes" in params:
            drain_kwargs["stuck_pipes"] = stuck_pipes
    except (TypeError, ValueError):
        pass
    drain_fn(proc, stdout_file, stderr_file, **drain_kwargs)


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

        use_windows_job = os.name == "nt"
        creationflags = (
            (
                getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", _CREATE_NEW_PROCESS_GROUP)
                | _CREATE_SUSPENDED
            )
            if use_windows_job
            else 0
        )
        start_new_session = not use_windows_job
        job: _WindowsJobObject | None = _WindowsJobObject() if use_windows_job else None
        try:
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
        except BaseException:
            if job is not None:
                job.close()
            raise

        if job is not None:
            assigned = False
            try:
                job.assign_process(proc.pid)
                assigned = True
                job.resume_process_threads(proc.pid)
            except BaseException:
                # Never allow a suspended child to continue uncontained after job setup failure.
                if assigned:
                    _terminate_windows_job_and_reap(job, proc)
                else:
                    job.close()
                    try:
                        proc.kill()
                    except OSError:
                        pass
                    try:
                        proc.wait(timeout=1.0)
                    except (OSError, subprocess.TimeoutExpired):
                        pass
                _safe_close_pipes(proc)
                raise

        def _bound_terminate(target: subprocess.Popen[bytes]) -> None:
            if job is not None and target is proc:
                _terminate_windows_job_and_reap(job, target)
            else:
                terminate_fn(target)

        stuck_pipes: set[Any] = set()
        try:
            assert proc.stdout is not None
            assert proc.stderr is not None
            deadline = time.monotonic() + timeout
            _call_drain_fn(
                drain_fn,
                proc,
                stdout_file,
                stderr_file,
                deadline=deadline,
                eff_timeout=timeout,
                eff_max_bytes=max_output_bytes,
                eff_cancel=cancel_event,
                terminate_fn=_bound_terminate,
                stuck_pipes=stuck_pipes,
            )
            while True:
                if cancel_event is not None and cancel_event.is_set():  # type: ignore[attr-defined]
                    _bound_terminate(proc)
                    raise asyncio.CancelledError()
                remaining_wait = deadline - time.monotonic()
                if remaining_wait <= 0:
                    _bound_terminate(proc)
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
            if proc.poll() is None:
                _bound_terminate(proc)
            elif job is not None:
                job.close()
            _safe_close_pipes(proc, skip_pipes=stuck_pipes)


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
    "COMMANDER_TOP_LEVEL_BOOL_FLAGS",
    "COMMANDER_TOP_LEVEL_FLAGS",
    "COMMANDER_TOP_LEVEL_VALUE_FLAGS",
    "DEFAULT_SAFE_ENV_KEYS",
    "RepoToolExec",
    "ResolvedUserCommand",
    "TrustedToolExec",
    "UserCommandExec",
    "build_safe_commander_argv",
    "execvpe_replace",
    "reject_leading_dash",
    "resolve_keeper_cli",
    "resolve_safe_keeper_executable",
    "run_bounded_popen_with_drain",
    "run_bounded_subprocess",
    "run_isolated",
    "validate_commander_subcommand_argv",
]
