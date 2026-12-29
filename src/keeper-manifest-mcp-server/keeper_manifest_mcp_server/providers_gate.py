"""Shared provider and manifest-path gates for MCP tool wrappers."""

from __future__ import annotations

import asyncio
import contextvars
import math
import os
import selectors
import signal
import subprocess
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from keeper_manifest.core.child_cwd import child_env_for_private_cwd, private_child_cwd
from keeper_manifest.core.resource_limits import ResourceLimitError, positive_int_env

from keeper_manifest_mcp_server.paths import resolve_safe_manifest_path

_SAFE_PROVIDERS = {"mock"}
_LIVE_PROVIDERS = {"commander", "service"}
_LIVE_PROVIDER_TRUE_VALUES = {"1"}
_LIVE_PROVIDER_OPT_IN = "KEEPER_MANIFEST_MCP_ALLOW_LIVE_PROVIDERS"
_TIMEOUT = positive_int_env("KEEPER_MANIFEST_MCP_SUBPROCESS_TIMEOUT_SECONDS", 60)
_OUTPUT_BYTES = 8 * 1024 * 1024
_DEFAULT_MAX_CONCURRENT_SUBPROCESSES = 4
_DEFAULT_CONCURRENCY_WAIT_SECONDS = 60.0
_STREAM_CHUNK_BYTES = 65_536
_READER_JOIN_TIMEOUT_SECONDS = 1.0
_STDLIB_SUBPROCESS_RUN = subprocess.run
_ALWAYS_STRIP_ENV_EXACT = frozenset(
    {
        "KEEPER_MANIFEST_MCP_SECRET",
        "KEEPER_MANIFEST_UNLOCK",
        "KEEPER_MANIFEST_PROVIDER",
    }
)
_SAFE_SUBPROCESS_ENV_EXACT = frozenset(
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
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
        "APPDATA",
        "LOCALAPPDATA",
        "PROGRAMDATA",
        "PYTHONDONTWRITEBYTECODE",
        "PYTHONUNBUFFERED",
        "PYTHONIOENCODING",
        "PYTHONUTF8",
        "PYTHONHASHSEED",
        "KEEPER_MANIFEST_WORKSPACE_ROOT",
    }
)
_LIVE_PROVIDER_ENV_EXACT = frozenset(
    {
        "KEEPER_EMAIL",
        "KEEPER_PASSWORD",
        "KEEPER_TOTP_SECRET",
        "KEEPER_CREDENTIAL",
        "KEEPER_CONFIG",
        "KEEPER_CONFIG_FILE",
        "KEEPER_SERVER",
        "KSM_CONFIG",
        "KSM_CONFIG_BASE64",
        "KSM_CONFIG_PATH",
        "KEEPER_MANIFEST_KSM_CONFIG",
        "KEEPER_MANIFEST_KSM_CONFIG_BASE64",
        "KEEPER_MANIFEST_KSM_CONFIG_JSON",
        "KEEPER_MANIFEST_LOGIN_HELPER",
        "KEEPER_MANIFEST_PREVIEW",
    }
)
_SAFE_SUBPROCESS_ENV_PREFIXES = (
    "LC_",
    "SSL_CERT_",
)


def _sanitized_subprocess_env() -> dict[str, str]:
    """Return a minimal sanitized environment for MCP child CLI processes."""
    allow_live = os.environ.get(_LIVE_PROVIDER_OPT_IN, "") in _LIVE_PROVIDER_TRUE_VALUES
    sanitized: dict[str, str] = {}
    for key, value in os.environ.items():
        upper = key.upper()
        if upper in _ALWAYS_STRIP_ENV_EXACT:
            continue
        allowed = upper in _SAFE_SUBPROCESS_ENV_EXACT or any(
            upper.startswith(prefix) for prefix in _SAFE_SUBPROCESS_ENV_PREFIXES
        )
        if not allowed and allow_live:
            allowed = upper in _LIVE_PROVIDER_ENV_EXACT
        if not allowed:
            continue
        sanitized[key] = value
    return child_env_for_private_cwd(sanitized)


_CURRENT_CANCEL_EVENT: contextvars.ContextVar[threading.Event | None] = contextvars.ContextVar(
    "keeper_manifest_mcp_cancel_event",
    default=None,
)


def _positive_float_env(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        parsed = float(raw.strip())
    except ValueError as exc:
        raise ResourceLimitError(f"{name} must be a positive finite number") from exc
    if not math.isfinite(parsed) or parsed <= 0:
        raise ResourceLimitError(f"{name} must be a positive finite number")
    return parsed


def _max_output_bytes() -> int:
    return positive_int_env("KEEPER_MANIFEST_MCP_MAX_OUTPUT_BYTES", _OUTPUT_BYTES)


def _max_concurrent_subprocesses() -> int:
    if "KEEPER_MANIFEST_MCP_MAX_CONCURRENT_SUBPROCESSES" in os.environ:
        return positive_int_env(
            "KEEPER_MANIFEST_MCP_MAX_CONCURRENT_SUBPROCESSES",
            _DEFAULT_MAX_CONCURRENT_SUBPROCESSES,
        )
    return positive_int_env(
        "KEEPER_MANIFEST_MCP_MAX_CONCURRENT_PROCESSES",
        _DEFAULT_MAX_CONCURRENT_SUBPROCESSES,
    )


def _subprocess_timeout_seconds() -> float:
    return _positive_float_env("KEEPER_MANIFEST_MCP_SUBPROCESS_TIMEOUT_SECONDS", float(_TIMEOUT))


def _concurrency_wait_seconds() -> float:
    return _positive_float_env(
        "KEEPER_MANIFEST_MCP_CONCURRENCY_WAIT_SECONDS",
        _DEFAULT_CONCURRENCY_WAIT_SECONDS,
    )


class _SubprocessSlotGate:
    """Dynamic concurrency gate allowing env-driven cap changes across calls."""

    def __init__(self) -> None:
        self._cond = threading.Condition()
        self._active = 0

    def acquire(
        self,
        *,
        max_slots: int,
        wait_timeout: float,
        cancel_event: threading.Event | None,
    ) -> None:
        deadline = time.monotonic() + wait_timeout
        with self._cond:
            while self._active >= max_slots:
                if cancel_event is not None and cancel_event.is_set():
                    raise asyncio.CancelledError()
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ResourceLimitError(
                        "MCP subprocess concurrency limit reached while waiting for an execution slot"
                    )
                self._cond.wait(timeout=min(0.02, remaining))
            if cancel_event is not None and cancel_event.is_set():
                raise asyncio.CancelledError()
            self._active += 1

    def release(self) -> None:
        with self._cond:
            if self._active > 0:
                self._active -= 1
            self._cond.notify_all()


_SLOT_GATE = _SubprocessSlotGate()


def _terminate_and_reap_process_group(proc: subprocess.Popen[bytes]) -> None:
    pgid = proc.pid
    self_pid = os.getpid()
    # Process groups (killpg / signal.SIGKILL) are POSIX-only. On native Windows
    # fall back to terminating the child process directly.
    use_group = hasattr(os, "killpg") and pgid > 1 and pgid != self_pid
    if use_group:
        try:
            os.killpg(pgid, signal.SIGTERM)
        except OSError:
            pass
    else:
        try:
            proc.terminate()
        except OSError:
            pass
    try:
        proc.wait(timeout=0.12)
    except subprocess.TimeoutExpired:
        pass
    if use_group:
        try:
            os.killpg(pgid, getattr(signal, "SIGKILL", signal.SIGTERM))
        except OSError:
            pass
    try:
        proc.wait(timeout=1.0)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            pass
        proc.wait()
    if use_group:
        reap_deadline = time.monotonic() + 0.15
        while time.monotonic() < reap_deadline:
            try:
                os.killpg(pgid, 0)
            except ProcessLookupError:
                break
            except PermissionError:
                break
            time.sleep(0.01)


def _decode_temp_output(handle: Any, *, max_bytes: int, label: str) -> str:
    handle.flush()
    handle.seek(0, os.SEEK_END)
    if handle.tell() > max_bytes:
        raise ResourceLimitError(f"MCP CLI {label} exceeded {max_bytes} bytes")
    handle.seek(0)
    return handle.read(max_bytes + 1).decode("utf-8", errors="replace")


def _drain_pipes_posix(
    proc: subprocess.Popen[bytes],
    stdout_file: Any,
    stderr_file: Any,
    *,
    deadline: float,
    eff_timeout: float,
    eff_max_bytes: int,
    eff_cancel: threading.Event | None,
    terminate_fn: Callable[[subprocess.Popen[bytes]], None] | None = None,
) -> None:
    assert proc.stdout is not None
    assert proc.stderr is not None
    eff_terminate = _terminate_and_reap_process_group if terminate_fn is None else terminate_fn
    totals = {"stdout": 0, "stderr": 0}
    with selectors.DefaultSelector() as sel:
        sel.register(proc.stdout, selectors.EVENT_READ, ("stdout", stdout_file))
        sel.register(proc.stderr, selectors.EVENT_READ, ("stderr", stderr_file))
        while sel.get_map():
            if eff_cancel is not None and eff_cancel.is_set():
                eff_terminate(proc)
                raise asyncio.CancelledError()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                eff_terminate(proc)
                raise TimeoutError(f"MCP CLI timed out after {eff_timeout:g}s")
            events = sel.select(timeout=min(0.02, remaining))
            for key, _mask in events:
                label, sink = key.data
                chunk = os.read(key.fd, _STREAM_CHUNK_BYTES)
                if not chunk:
                    sel.unregister(key.fileobj)
                    continue
                totals[label] += len(chunk)
                if totals[label] > eff_max_bytes:
                    eff_terminate(proc)
                    raise ResourceLimitError(f"MCP CLI {label} exceeded {eff_max_bytes} bytes")
                sink.write(chunk)


def _drain_pipes_windows(
    proc: subprocess.Popen[bytes],
    stdout_file: Any,
    stderr_file: Any,
    *,
    deadline: float,
    eff_timeout: float,
    eff_max_bytes: int,
    eff_cancel: threading.Event | None,
    terminate_fn: Callable[[subprocess.Popen[bytes]], None] | None = None,
    stuck_pipes: set[Any] | None = None,
) -> None:
    """Drain subprocess stdout/stderr via daemon threads (Windows select rejects pipes)."""
    assert proc.stdout is not None
    assert proc.stderr is not None
    eff_terminate = _terminate_and_reap_process_group if terminate_fn is None else terminate_fn
    stop_event = threading.Event()
    quota_error: list[ResourceLimitError] = []
    sink_error: list[OSError | ValueError] = []
    error_lock = threading.Lock()

    def _reader(label: str, pipe: Any, sink: Any) -> None:
        total = 0
        fd: int | None
        try:
            fd = pipe.fileno()
        except (AttributeError, OSError, ValueError):
            fd = None
        read_fn = None if fd is not None else getattr(pipe, "read1", pipe.read)
        while not stop_event.is_set():
            try:
                if fd is not None:
                    chunk = os.read(fd, _STREAM_CHUNK_BYTES)
                else:
                    assert read_fn is not None
                    chunk = read_fn(_STREAM_CHUNK_BYTES)
            except (OSError, ValueError):
                break
            if not chunk:
                break
            total += len(chunk)
            if total > eff_max_bytes:
                with error_lock:
                    if not quota_error:
                        quota_error.append(ResourceLimitError(f"MCP CLI {label} exceeded {eff_max_bytes} bytes"))
                stop_event.set()
                break
            try:
                sink.write(chunk)
            except (OSError, ValueError) as exc:
                with error_lock:
                    if not sink_error:
                        sink_error.append(exc)
                stop_event.set()
                break

    pipe_threads = [
        (proc.stdout, threading.Thread(target=_reader, args=("stdout", proc.stdout, stdout_file), daemon=True)),
        (proc.stderr, threading.Thread(target=_reader, args=("stderr", proc.stderr, stderr_file), daemon=True)),
    ]
    for _pipe, thread in pipe_threads:
        thread.start()

    terminated = False
    joined = False

    def _terminate_and_join_bounded() -> None:
        nonlocal terminated, joined
        stop_event.set()
        if not terminated:
            terminated = True
            eff_terminate(proc)
        if not joined:
            joined = True
            join_deadline = time.monotonic() + _READER_JOIN_TIMEOUT_SECONDS
            for pipe, thread in pipe_threads:
                remaining_join = join_deadline - time.monotonic()
                if thread.is_alive() and remaining_join > 0:
                    thread.join(timeout=remaining_join)
                if thread.is_alive() and stuck_pipes is not None:
                    stuck_pipes.add(pipe)

    try:
        while any(thread.is_alive() for _pipe, thread in pipe_threads):
            if stop_event.is_set():
                _terminate_and_join_bounded()
                with error_lock:
                    if quota_error:
                        raise quota_error[0]
                    if sink_error:
                        raise sink_error[0]
                break
            if eff_cancel is not None and eff_cancel.is_set():
                _terminate_and_join_bounded()
                raise asyncio.CancelledError()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _terminate_and_join_bounded()
                raise TimeoutError(f"MCP CLI timed out after {eff_timeout:g}s")
            time.sleep(min(0.02, remaining))
    finally:
        stop_event.set()
        if not joined and any(thread.is_alive() for _pipe, thread in pipe_threads):
            _terminate_and_join_bounded()

    with error_lock:
        if quota_error:
            raise quota_error[0]
        if sink_error:
            raise sink_error[0]


def run_cli_bounded(
    cmd: list[str],
    *,
    timeout: float | None = None,
    max_output_bytes: int | None = None,
    cancel_event: threading.Event | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run a CLI child with bounded concurrency, live output quotas, and process-group reaping."""
    eff_timeout = _subprocess_timeout_seconds() if timeout is None else float(timeout)
    if isinstance(timeout, bool) or not math.isfinite(eff_timeout) or eff_timeout <= 0:
        raise ResourceLimitError("MCP subprocess timeout must be a positive finite number")
    eff_max_bytes = _max_output_bytes() if max_output_bytes is None else int(max_output_bytes)
    if isinstance(max_output_bytes, bool) or eff_max_bytes <= 0:
        raise ResourceLimitError("MCP max_output_bytes must be a positive integer")
    eff_cancel = cancel_event if cancel_event is not None else _CURRENT_CANCEL_EVENT.get()
    max_slots = _max_concurrent_subprocesses()
    wait_timeout = _concurrency_wait_seconds()

    _SLOT_GATE.acquire(
        max_slots=max_slots,
        wait_timeout=wait_timeout,
        cancel_event=eff_cancel,
    )
    try:
        from keeper_manifest.core.boundaries import exec as km_exec  # noqa: PLC0415

        with private_child_cwd() as cwd:
            run_override = subprocess.run if subprocess.run is not _STDLIB_SUBPROCESS_RUN else None
            drain_fn = _drain_pipes_windows if os.name == "nt" else _drain_pipes_posix
            return km_exec.run_bounded_popen_with_drain(
                cmd,
                cwd=cwd,
                env=_sanitized_subprocess_env(),
                timeout=eff_timeout,
                max_output_bytes=eff_max_bytes,
                cancel_event=eff_cancel,
                drain_fn=drain_fn,
                terminate_fn=_terminate_and_reap_process_group,
                decode_fn=_decode_temp_output,
                limit_error_cls=ResourceLimitError,
                run_override=run_override,
            )
    finally:
        _SLOT_GATE.release()


_MAX_MCP_STRING_LEN = 256


def validate_mcp_string(
    value: Any,
    *,
    field: str,
    max_len: int = _MAX_MCP_STRING_LEN,
    allow_none: bool = False,
) -> str | None:
    """Validate an MCP string parameter against type, emptiness, length, and control chars."""
    if value is None:
        if allow_none:
            return None
        raise ValueError(f"invalid {field}: must be a non-empty string")
    if isinstance(value, bool) or not isinstance(value, str):
        raise ValueError(f"invalid {field}: must be a string")
    if not value or not value.strip():
        raise ValueError(f"invalid {field}: must be a non-empty string")
    if len(value) > max_len:
        raise ValueError(f"invalid {field}: exceeds maximum length ({max_len})")
    if any(ord(ch) < 32 or ord(ch) == 127 or ch in {"\u0085", "\u2028", "\u2029"} for ch in value):
        raise ValueError(f"invalid {field}: contains control characters")
    return value


def validate_mcp_int(value: Any, *, field: str) -> int:
    """Validate an MCP integer parameter, rejecting booleans and non-integers."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"invalid {field}: must be an integer")
    return value


def _normalize_provider(provider: Any) -> Any:
    if provider is None:
        return "mock"
    if isinstance(provider, str):
        stripped = provider.strip()
        return stripped if stripped else ""
    return provider


def _allowed_providers() -> set[str]:
    allowed = set(_SAFE_PROVIDERS)
    if os.environ.get(_LIVE_PROVIDER_OPT_IN, "").strip().lower() in _LIVE_PROVIDER_TRUE_VALUES:
        allowed.update(_LIVE_PROVIDERS)
    return allowed


def _provider_error(provider: Any) -> dict[str, Any] | None:
    try:
        validated = validate_mcp_string(provider, field="provider")
    except ValueError as exc:
        return {"error": str(exc), "redacted": True}
    assert validated is not None
    normalized = validated.strip()
    if normalized in _allowed_providers():
        return None
    return {
        "error": (f"provider '{normalized}' not allowed; set {_LIVE_PROVIDER_OPT_IN}=1 to enable live providers"),
        "redacted": True,
    }


check_provider_allowed = _provider_error


def _resolve_manifest_path(manifest_path: Any, **extra: Any) -> tuple[Path, dict[str, Any] | None]:
    try:
        return resolve_safe_manifest_path(manifest_path), None
    except ValueError as exc:
        fallback = Path(manifest_path) if isinstance(manifest_path, (str, Path)) else Path(".")
        return fallback, {
            "error": str(exc),
            "manifest_path": "[redacted]",
            "redacted": True,
            **extra,
        }
