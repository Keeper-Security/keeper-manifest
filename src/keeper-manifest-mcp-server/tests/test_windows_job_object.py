"""Cross-platform unit tests for Win32 Job Object ownership and bounded pipe draining."""

from __future__ import annotations

import asyncio
import ctypes
import os
import subprocess
import threading
import time
from typing import Any

import pytest
from keeper_manifest.core.boundaries import exec as km_exec
from keeper_manifest.core.resource_limits import ResourceLimitError

from keeper_manifest_mcp_server import providers_gate

_WIN32_FUNCTIONS = (
    "CreateJobObjectW",
    "SetInformationJobObject",
    "AssignProcessToJobObject",
    "TerminateJobObject",
    "OpenProcess",
    "CreateToolhelp32Snapshot",
    "Thread32First",
    "Thread32Next",
    "OpenThread",
    "ResumeThread",
    "CloseHandle",
    "GetExitCodeProcess",
)


class _FakePipe:
    def __init__(self, *, chunks: list[bytes] | None = None, block_event: threading.Event | None = None) -> None:
        self._chunks = list(chunks or [])
        self._block_event = block_event
        self.closed = False

    def read1(self, _size: int) -> bytes:
        if self._block_event is not None:
            self._block_event.wait(timeout=5.0)
            return b""
        if self._chunks:
            return self._chunks.pop(0)
        return b""

    def read(self, size: int) -> bytes:
        return self.read1(size)

    def close(self) -> None:
        self.closed = True


class _FakePopen:
    def __init__(
        self,
        pid: int = 4242,
        *,
        stdout: _FakePipe | None = None,
        stderr: _FakePipe | None = None,
        exit_on_kill: bool = True,
    ) -> None:
        self.pid = pid
        self.stdout = stdout if stdout is not None else _FakePipe()
        self.stderr = stderr if stderr is not None else _FakePipe()
        self.returncode: int | None = None
        self.killed = False
        self.waited = False
        self._exit_on_kill = exit_on_kill

    def poll(self) -> int | None:
        return self.returncode

    def kill(self) -> None:
        self.killed = True
        if self._exit_on_kill:
            self.returncode = -9

    def wait(self, timeout: float | None = None) -> int:
        _ = timeout
        self.waited = True
        if self.returncode is None:
            raise subprocess.TimeoutExpired(cmd=["fake"], timeout=timeout or 0.0)
        return self.returncode


class _FakeWin32Func:
    def __init__(self, impl: Any) -> None:
        self._impl = impl
        self.argtypes: Any = None
        self.restype: Any = None

    def __call__(self, *args: Any) -> Any:
        return self._impl(*args)


class _FakeKernel32:
    def __init__(
        self,
        *,
        job_handle: int = 0x1001,
        proc_handle: int = 0x2002,
        snap_handle: int = 0x3003,
        thread_handle: int = 0x4004,
        threads: list[tuple[int, int]] | None = None,
        create_job_ok: bool = True,
        set_info_ok: bool = True,
        assign_ok: bool = True,
        terminate_ok: bool = True,
        resume_return: int = 1,
        exit_code: int = 259,
        open_proc_ok: bool = True,
    ) -> None:
        self.events: list[tuple[str, Any]] = []
        self.open_handles: set[int] = set()
        self.closed_handles: list[int] = []
        self.limit_flags: int | None = None
        self.info_class: int | None = None
        self.info_size: int | None = None
        self._job_handle = job_handle
        self._proc_handle = proc_handle
        self._snap_handle = snap_handle
        self._thread_handle = thread_handle
        self._threads = [(9999, 100), (4242, 200)] if threads is None else list(threads)
        self._thread_idx = 0
        self._create_job_ok = create_job_ok
        self._set_info_ok = set_info_ok
        self._assign_ok = assign_ok
        self._terminate_ok = terminate_ok
        self._resume_return = resume_return
        self._exit_code = exit_code
        self._open_proc_ok = open_proc_ok

        self.CreateJobObjectW = _FakeWin32Func(self._create_job)
        self.SetInformationJobObject = _FakeWin32Func(self._set_info)
        self.AssignProcessToJobObject = _FakeWin32Func(self._assign)
        self.TerminateJobObject = _FakeWin32Func(self._terminate)
        self.OpenProcess = _FakeWin32Func(self._open_process)
        self.CreateToolhelp32Snapshot = _FakeWin32Func(self._snapshot)
        self.Thread32First = _FakeWin32Func(self._thread_first)
        self.Thread32Next = _FakeWin32Func(self._thread_next)
        self.OpenThread = _FakeWin32Func(self._open_thread)
        self.ResumeThread = _FakeWin32Func(self._resume_thread)
        self.CloseHandle = _FakeWin32Func(self._close_handle)
        self.GetExitCodeProcess = _FakeWin32Func(self._get_exit_code)

    def _create_job(self, sec_attrs: Any, name: Any) -> int | None:
        self.events.append(("CreateJobObjectW", (sec_attrs, name)))
        if not self._create_job_ok:
            return None
        self.open_handles.add(self._job_handle)
        return self._job_handle

    def _set_info(self, job: int, info_class: int, info_ptr: Any, info_size: int) -> int:
        self.events.append(("SetInformationJobObject", (job, info_class, info_size)))
        self.info_class = info_class
        self.info_size = info_size
        info_obj = ctypes.cast(info_ptr, ctypes.POINTER(km_exec._JOBOBJECT_EXTENDED_LIMIT_INFORMATION)).contents
        self.limit_flags = int(info_obj.BasicLimitInformation.LimitFlags)
        return 1 if self._set_info_ok else 0

    def _assign(self, job: int, h_proc: int) -> int:
        self.events.append(("AssignProcessToJobObject", (job, h_proc)))
        return 1 if self._assign_ok else 0

    def _terminate(self, job: int, exit_code: int) -> int:
        self.events.append(("TerminateJobObject", (job, exit_code)))
        return 1 if self._terminate_ok else 0

    def _open_process(self, access: int, inherit: bool, pid: int) -> int | None:
        self.events.append(("OpenProcess", (access, bool(inherit), pid)))
        if not self._open_proc_ok:
            return None
        self.open_handles.add(self._proc_handle)
        return self._proc_handle

    def _snapshot(self, flags: int, pid: int) -> int | None:
        self.events.append(("CreateToolhelp32Snapshot", (flags, pid)))
        self.open_handles.add(self._snap_handle)
        return self._snap_handle

    def _fill_entry(self, entry_ptr: Any, owner_pid: int, tid: int) -> None:
        entry = ctypes.cast(entry_ptr, ctypes.POINTER(km_exec._THREADENTRY32)).contents
        assert entry.dwSize == ctypes.sizeof(km_exec._THREADENTRY32)
        entry.th32OwnerProcessID = owner_pid
        entry.th32ThreadID = tid

    def _thread_first(self, h_snap: int, entry_ptr: Any) -> int:
        self.events.append(("Thread32First", h_snap))
        self._thread_idx = 0
        if not self._threads:
            return 0
        owner_pid, tid = self._threads[0]
        self._fill_entry(entry_ptr, owner_pid, tid)
        self._thread_idx = 1
        return 1

    def _thread_next(self, h_snap: int, entry_ptr: Any) -> int:
        self.events.append(("Thread32Next", h_snap))
        if self._thread_idx >= len(self._threads):
            return 0
        owner_pid, tid = self._threads[self._thread_idx]
        self._fill_entry(entry_ptr, owner_pid, tid)
        self._thread_idx += 1
        return 1

    def _open_thread(self, access: int, inherit: bool, tid: int) -> int:
        self.events.append(("OpenThread", (access, bool(inherit), tid)))
        self.open_handles.add(self._thread_handle)
        return self._thread_handle

    def _resume_thread(self, h_thread: int) -> int:
        self.events.append(("ResumeThread", h_thread))
        return self._resume_return

    def _close_handle(self, handle: int) -> int:
        self.events.append(("CloseHandle", handle))
        assert handle in self.open_handles, f"double-close or unknown handle: {handle:#x}"
        self.open_handles.remove(handle)
        self.closed_handles.append(handle)
        return 1

    def _get_exit_code(self, h_proc: int, out_ptr: Any) -> int:
        self.events.append(("GetExitCodeProcess", h_proc))
        out_val = ctypes.cast(out_ptr, ctypes.POINTER(ctypes.c_uint32)).contents
        out_val.value = self._exit_code
        return 1


def test_win32_job_struct_layouts_and_argtypes() -> None:
    ptr_size = ctypes.sizeof(ctypes.c_size_t)
    assert ctypes.sizeof(km_exec._LARGE_INTEGER) == 8
    assert ctypes.sizeof(km_exec._IO_COUNTERS) == 48
    assert ctypes.sizeof(km_exec._THREADENTRY32) == 28
    if ptr_size == 8:
        assert ctypes.sizeof(km_exec._JOBOBJECT_BASIC_LIMIT_INFORMATION) == 64
        assert ctypes.sizeof(km_exec._JOBOBJECT_EXTENDED_LIMIT_INFORMATION) == 144
        assert km_exec._JOBOBJECT_EXTENDED_LIMIT_INFORMATION.BasicLimitInformation.offset == 0
        assert km_exec._JOBOBJECT_EXTENDED_LIMIT_INFORMATION.IoInfo.offset == 64
        assert km_exec._JOBOBJECT_EXTENDED_LIMIT_INFORMATION.ProcessMemoryLimit.offset == 112
        assert km_exec._JOBOBJECT_EXTENDED_LIMIT_INFORMATION.PeakJobMemoryUsed.offset == 136
    else:
        assert ctypes.sizeof(km_exec._JOBOBJECT_BASIC_LIMIT_INFORMATION) == 48
        assert ctypes.sizeof(km_exec._JOBOBJECT_EXTENDED_LIMIT_INFORMATION) == 112

    fake = _FakeKernel32()
    km_exec._configure_kernel32(fake)
    for name in _WIN32_FUNCTIONS:
        fn = getattr(fake, name)
        assert fn.argtypes is not None, f"{name} missing argtypes"
        assert fn.restype is not None, f"{name} missing restype"


def test_windows_job_zero_race_launch_assign_resume_and_terminate(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    fake = _FakeKernel32()
    km_exec._configure_kernel32(fake)
    captured_flags: list[int] = []
    proc = _FakePopen(pid=4242)

    def _fake_popen(*_args: Any, **kwargs: Any) -> _FakePopen:
        fake.events.append(("Popen", kwargs.get("creationflags", 0)))
        captured_flags.append(int(kwargs.get("creationflags", 0)))
        assert kwargs.get("start_new_session") is False
        return proc

    def _fake_drain(
        target: Any,
        _out: Any,
        _err: Any,
        *,
        terminate_fn: Any,
        stuck_pipes: set[Any],
        **_kwargs: Any,
    ) -> None:
        assert target is proc
        assert isinstance(stuck_pipes, set)
        terminate_fn(target)
        proc.returncode = 1
        raise TimeoutError("simulated timeout")

    monkeypatch.setattr(os, "name", "nt")
    monkeypatch.setattr(km_exec, "_load_win32_kernel32", lambda: fake)
    monkeypatch.setattr(km_exec, "_win32_last_error", lambda: 5)
    monkeypatch.setattr(subprocess, "Popen", _fake_popen)

    with pytest.raises(TimeoutError, match="simulated timeout"):
        km_exec.run_bounded_popen_with_drain(
            ["dummy.exe"],
            cwd=str(tmp_path),
            env={},
            timeout=1.0,
            max_output_bytes=1024,
            cancel_event=None,
            drain_fn=_fake_drain,
            terminate_fn=lambda _p: None,
            decode_fn=providers_gate._decode_temp_output,
            limit_error_cls=ResourceLimitError,
        )

    assert captured_flags
    flags = captured_flags[0]
    assert flags & 0x00000004  # CREATE_SUSPENDED
    assert flags & 0x00000200  # CREATE_NEW_PROCESS_GROUP
    assert not (flags & 0x01000000)  # no CREATE_BREAKAWAY_FROM_JOB

    assert fake.info_class == 9
    assert fake.info_size == ctypes.sizeof(km_exec._JOBOBJECT_EXTENDED_LIMIT_INFORMATION)
    assert fake.limit_flags == 0x00002000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    assert not (fake.limit_flags & 0x00000800)  # no JOB_OBJECT_LIMIT_BREAKAWAY_OK
    assert not (fake.limit_flags & 0x00001000)  # no JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK

    names = [name for name, _payload in fake.events]
    assert names.index("CreateJobObjectW") < names.index("SetInformationJobObject") < names.index("Popen")
    assert names.index("Popen") < names.index("AssignProcessToJobObject") < names.index("ResumeThread")
    assert names.index("ResumeThread") < names.index("TerminateJobObject")
    assert fake.open_handles == set()
    assert proc.stdout.closed is True
    assert proc.stderr.closed is True


@pytest.mark.parametrize(
    "scenario",
    ["create_fail", "set_info_fail", "assign_fail", "resume_fail", "no_matching_thread"],
)
def test_windows_job_setup_failures_fail_closed_and_close_all_handles(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
    scenario: str,
) -> None:
    kwargs: dict[str, Any] = {}
    if scenario == "create_fail":
        kwargs["create_job_ok"] = False
    elif scenario == "set_info_fail":
        kwargs["set_info_ok"] = False
    elif scenario == "assign_fail":
        kwargs["assign_ok"] = False
    elif scenario == "resume_fail":
        kwargs["resume_return"] = 0xFFFFFFFF
    elif scenario == "no_matching_thread":
        kwargs["threads"] = [(9999, 100)]

    fake = _FakeKernel32(**kwargs)
    km_exec._configure_kernel32(fake)
    popen_called = False
    proc = _FakePopen(pid=4242)

    def _fake_popen(*_args: Any, **_kwargs: Any) -> _FakePopen:
        nonlocal popen_called
        popen_called = True
        return proc

    monkeypatch.setattr(os, "name", "nt")
    monkeypatch.setattr(km_exec, "_load_win32_kernel32", lambda: fake)
    monkeypatch.setattr(km_exec, "_win32_last_error", lambda: 5)
    monkeypatch.setattr(subprocess, "Popen", _fake_popen)

    with pytest.raises(OSError):
        km_exec.run_bounded_popen_with_drain(
            ["dummy.exe"],
            cwd=str(tmp_path),
            env={},
            timeout=1.0,
            max_output_bytes=1024,
            cancel_event=None,
            drain_fn=lambda *_a, **_kw: None,
            terminate_fn=lambda _p: None,
            decode_fn=providers_gate._decode_temp_output,
            limit_error_cls=ResourceLimitError,
        )

    assert fake.open_handles == set()
    if scenario in {"create_fail", "set_info_fail"}:
        assert not popen_called
    elif scenario == "assign_fail":
        assert popen_called
        assert proc.killed is True
        assert proc.stdout.closed is True
        assert proc.stderr.closed is True
        assert "ResumeThread" not in [name for name, _ in fake.events]
    else:
        assert popen_called
        assert "TerminateJobObject" in [name for name, _ in fake.events]
        assert proc.stdout.closed is True
        assert proc.stderr.closed is True


def test_windows_job_terminate_failure_falls_back_to_proc_kill() -> None:
    fake = _FakeKernel32(terminate_ok=False)
    km_exec._configure_kernel32(fake)
    job = km_exec._WindowsJobObject(kernel32=fake)
    proc = _FakePopen(pid=4242)

    km_exec._terminate_windows_job_and_reap(job, proc)  # type: ignore[arg-type]

    assert proc.killed is True
    assert proc.waited is True
    assert fake.open_handles == set()


def test_win32_process_is_alive_checks_still_active() -> None:
    alive_k32 = _FakeKernel32(exit_code=259)
    assert km_exec._win32_process_is_alive(4242, kernel32=alive_k32) is True
    assert alive_k32.open_handles == set()

    dead_k32 = _FakeKernel32(exit_code=0)
    assert km_exec._win32_process_is_alive(4242, kernel32=dead_k32) is False
    assert dead_k32.open_handles == set()

    no_proc_k32 = _FakeKernel32(open_proc_ok=False)
    assert km_exec._win32_process_is_alive(4242, kernel32=no_proc_k32) is False
    assert no_proc_k32.open_handles == set()


def test_drain_pipes_windows_skips_closing_stuck_pipe_after_bounded_join(monkeypatch: pytest.MonkeyPatch) -> None:
    release_pipe = threading.Event()
    blocked_stdout = _FakePipe(block_event=release_pipe)
    normal_stderr = _FakePipe(chunks=[b""])
    proc = _FakePopen(pid=4242, stdout=blocked_stdout, stderr=normal_stderr)
    order: list[str] = []
    stuck_pipes: set[Any] = set()

    def _fake_terminate(_target: Any) -> None:
        order.append("terminate")
        proc.returncode = 1

    monkeypatch.setattr(providers_gate, "_READER_JOIN_TIMEOUT_SECONDS", 0.08)

    import tempfile

    try:
        cancel = threading.Event()
        cancel.set()
        with tempfile.TemporaryFile() as out_f, tempfile.TemporaryFile() as err_f:
            started = time.monotonic()
            with pytest.raises(asyncio.CancelledError):
                providers_gate._drain_pipes_windows(
                    proc,  # type: ignore[arg-type]
                    out_f,
                    err_f,
                    deadline=time.monotonic() + 5.0,
                    eff_timeout=5.0,
                    eff_max_bytes=1024,
                    eff_cancel=cancel,
                    terminate_fn=_fake_terminate,
                    stuck_pipes=stuck_pipes,
                )
            elapsed = time.monotonic() - started
        assert order == ["terminate"]
        assert elapsed < 1.0
        assert blocked_stdout in stuck_pipes
        assert normal_stderr not in stuck_pipes

        km_exec._safe_close_pipes(proc, skip_pipes=stuck_pipes)  # type: ignore[arg-type]
        assert blocked_stdout.closed is False
        assert normal_stderr.closed is True
    finally:
        release_pipe.set()
