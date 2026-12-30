"""Regression: Wave-2 tools use safe-path `-m keeper_manifest.cli` invocations (G-002)."""

from __future__ import annotations

import importlib
import os
import subprocess
import sys
from types import SimpleNamespace

# Capture the real subprocess function before tests monkeypatch it; the gate
# deliberately routes patched subprocess.run calls through its test seam.
from keeper_manifest_mcp_server import providers_gate as _providers_gate  # noqa: F401,E402


def test_km_validate_subprocess_uses_cli_module_not_main(monkeypatch, tmp_path) -> None:
    argv: list[list[str]] = []

    def fake_run(cmd: list[str], **_kwargs):  # type: ignore[no-untyped-def]
        argv.append(list(cmd))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.delenv("KEEPER_MANIFEST_WORKSPACE_ROOT", raising=False)
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_ALLOW_ANY_PATH", "1")
    monkeypatch.setattr(subprocess, "run", fake_run)
    mf = tmp_path / "minimal.yaml"
    mf.write_text("schema: keeper-vault.v1\nrecords: []\n")

    km_validate_mod = importlib.import_module("keeper_manifest_mcp_server.tools.km_validate")
    km_validate_mod.km_validate(str(mf))

    assert argv, "subprocess.run should have been invoked"
    cmd = argv[0]
    assert "keeper_manifest.cli.main" not in cmd
    assert "-P" in cmd
    i = cmd.index("-m")
    assert cmd[i + 1] == "keeper_manifest.cli"


def test_km_plan_subprocess_uses_cli_module_not_main(monkeypatch, tmp_path) -> None:
    argv: list[list[str]] = []

    def fake_run(cmd: list[str], **_kwargs):  # type: ignore[no-untyped-def]
        argv.append(list(cmd))
        return SimpleNamespace(returncode=0, stdout="[]", stderr="")

    monkeypatch.delenv("KEEPER_MANIFEST_WORKSPACE_ROOT", raising=False)
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_ALLOW_ANY_PATH", "1")
    monkeypatch.setattr(subprocess, "run", fake_run)
    mf = tmp_path / "minimal.yaml"
    mf.write_text("schema: keeper-vault.v1\nrecords: []\n")

    km_plan_mod = importlib.import_module("keeper_manifest_mcp_server.tools.km_plan")
    km_plan_mod.km_plan(str(mf))

    assert argv
    cmd = argv[0]
    assert "keeper_manifest.cli.main" not in cmd
    assert "-P" in cmd
    i = cmd.index("-m")
    assert cmd[i + 1] == "keeper_manifest.cli"


def test_km_apply_dry_subprocess_uses_cli_module_not_main(monkeypatch, tmp_path) -> None:
    argv: list[list[str]] = []

    def fake_run(cmd: list[str], **_kwargs):  # type: ignore[no-untyped-def]
        argv.append(list(cmd))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.delenv("KEEPER_MANIFEST_WORKSPACE_ROOT", raising=False)
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_ALLOW_ANY_PATH", "1")
    monkeypatch.setattr(subprocess, "run", fake_run)
    mf = tmp_path / "minimal.yaml"
    mf.write_text("schema: keeper-vault.v1\nrecords: []\n")

    km_apply_dry_mod = importlib.import_module("keeper_manifest_mcp_server.tools.km_apply_dry")
    km_apply_dry_mod.km_apply_dry(str(mf))

    assert argv
    cmd = argv[0]
    assert "keeper_manifest.cli.main" not in cmd
    assert "-P" in cmd
    i = cmd.index("-m")
    assert cmd[i + 1] == "keeper_manifest.cli"


def test_safe_path_cli_does_not_import_checkout_click_module(tmp_path) -> None:
    marker = tmp_path / "click-shadow-loaded"
    (tmp_path / "click.py").write_text(f"from pathlib import Path\nPath({str(marker)!r}).write_text('executed')\n")
    result = subprocess.run(
        [sys.executable, "-P", "-m", "keeper_manifest.cli", "--help"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
        env=os.environ.copy(),
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    assert not marker.exists()


def test_km_validate_does_not_import_click_from_untrusted_checkout(monkeypatch, tmp_path) -> None:
    marker = tmp_path / "click-shadow-loaded"
    (tmp_path / "click.py").write_text(
        f"from pathlib import Path\nPath({str(marker)!r}).write_text('executed')\n"
        "raise RuntimeError('checkout click.py must not load')\n",
        encoding="utf-8",
    )
    manifest = tmp_path / "minimal.yaml"
    manifest.write_text("schema: keeper-vault.v1\nrecords: []\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("KEEPER_MANIFEST_WORKSPACE_ROOT", raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_MCP_ALLOW_ANY_PATH", raising=False)

    from keeper_manifest_mcp_server.tools.km_validate import km_validate

    result = km_validate(str(manifest))

    assert result["exit_code"] != -1
    assert not marker.exists()


# ── Live running output cap, process-tree reap & slot hygiene ────────────────


def _pid_is_alive(pid: int) -> bool:
    import ctypes
    import os

    if pid <= 0:
        return False
    if os.name == "nt":
        process_query_limited_information = 0x1000
        still_active = 259
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
        kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        kernel32.OpenProcess.restype = ctypes.c_void_p
        kernel32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
        kernel32.GetExitCodeProcess.restype = ctypes.c_int
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_int
        h_proc = kernel32.OpenProcess(process_query_limited_information, False, pid)
        if not h_proc or h_proc == ctypes.c_void_p(-1).value:
            return False
        try:
            exit_code = ctypes.c_uint32(0)
            if not kernel32.GetExitCodeProcess(h_proc, ctypes.byref(exit_code)):
                return True
            return int(exit_code.value) == still_active
        finally:
            kernel32.CloseHandle(h_proc)

    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _force_cleanup_pids(pids: list[int]) -> None:
    import ctypes
    import os
    import signal
    import time

    self_pid = os.getpid()
    safe_pids = [pid for pid in set(pids) if pid > 1 and pid != self_pid]
    if os.name == "nt":
        process_terminate = 0x0001
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
        kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        kernel32.OpenProcess.restype = ctypes.c_void_p
        kernel32.TerminateProcess.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        kernel32.TerminateProcess.restype = ctypes.c_int
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_int
        for pid in safe_pids:
            h_proc = kernel32.OpenProcess(process_terminate, False, pid)
            if h_proc and h_proc != ctypes.c_void_p(-1).value:
                try:
                    kernel32.TerminateProcess(h_proc, 1)
                finally:
                    kernel32.CloseHandle(h_proc)
    else:
        sigkill = getattr(signal, "SIGKILL", signal.SIGTERM)
        for pid in safe_pids:
            try:
                os.kill(pid, sigkill)
            except ProcessLookupError:
                continue
            except OSError:
                continue
    deadline = time.monotonic() + 0.5
    for pid in safe_pids:
        while _pid_is_alive(pid) and time.monotonic() < deadline:
            if hasattr(os, "waitpid"):
                try:
                    os.waitpid(pid, os.WNOHANG)
                except ChildProcessError:
                    pass
            time.sleep(0.02)


def _count_open_fds(max_fd: int = 512) -> int:
    import os

    count = 0
    for fd in range(3, max_fd):
        try:
            os.fstat(fd)
            count += 1
        except OSError:
            pass
    return count


def test_run_cli_bounded_enforces_running_stdout_and_stderr_quota_and_reaps_child(
    monkeypatch,
    tmp_path,
) -> None:
    import sys
    import time

    import pytest
    from keeper_manifest.core.resource_limits import ResourceLimitError

    from keeper_manifest_mcp_server.providers_gate import run_cli_bounded

    cap_bytes = 4096
    secret_canary = "OverflowSecretCanary987654"  # pragma: allowlist secret
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_MAX_OUTPUT_BYTES", str(cap_bytes))
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")

    # 1. Exact cap on both stdout and stderr succeeds cleanly.
    exact_script = (
        "import sys; "
        f"sys.stdout.buffer.write(b'x' * {cap_bytes}); "
        f"sys.stderr.buffer.write(b'y' * {cap_bytes}); "
        "sys.stdout.flush(); sys.stderr.flush()"
    )
    exact = run_cli_bounded([sys.executable, "-B", "-c", exact_script])
    assert exact.returncode == 0
    assert len(exact.stdout.encode("utf-8")) == cap_bytes
    assert len(exact.stderr.encode("utf-8")) == cap_bytes

    # 2. Cap + 1 on stdout and independently on stderr kills & reaps before sleep finishes.
    for stream_name in ("stdout", "stderr"):
        pid_file = tmp_path / f"overflow-{stream_name}.pid"
        prefix = f"password={secret_canary}:".encode()
        filler_len = (cap_bytes + 1) - len(prefix)
        flood_script = (
            "import os, pathlib, sys, time; "
            f"pathlib.Path({str(pid_file)!r}).write_text(str(os.getpid())); "
            f"stream = sys.{stream_name}.buffer; "
            f"stream.write({prefix!r} + (b'z' * {filler_len})); "
            "stream.flush(); "
            "time.sleep(1.8)"
        )
        started = time.monotonic()
        spawned_pid = -1
        try:
            with pytest.raises(ResourceLimitError) as exc_info:
                run_cli_bounded([sys.executable, "-B", "-c", flood_script])
            elapsed = time.monotonic() - started
            spawned_pid = int(pid_file.read_text().strip()) if pid_file.exists() else -1
            assert elapsed < 1.2, f"{stream_name} overflow took {elapsed:.2f}s (waited for sleep)"
            assert secret_canary not in str(exc_info.value)
            assert spawned_pid > 0
            assert not _pid_is_alive(spawned_pid)
        finally:
            if pid_file.exists() and spawned_pid <= 0:
                spawned_pid = int(pid_file.read_text().strip() or "-1")
            _force_cleanup_pids([spawned_pid])


def test_run_cli_bounded_timeout_reaps_owned_process_group_and_closes_fds(
    monkeypatch,
    tmp_path,
) -> None:
    import sys

    import pytest

    from keeper_manifest_mcp_server.providers_gate import run_cli_bounded

    monkeypatch.setenv("KEEPER_MANIFEST_MCP_SUBPROCESS_TIMEOUT_SECONDS", "1")
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")
    pids_file = tmp_path / "timeout-pids.txt"
    script = (
        "import os, pathlib, subprocess, sys, time; "
        "grand = subprocess.Popen([sys.executable, '-B', '-c', 'import time; time.sleep(10)']); "
        f"pathlib.Path({str(pids_file)!r}).write_text(f'{{os.getpid()}},{{grand.pid}}'); "
        "time.sleep(10)"
    )
    fds_before = _count_open_fds()
    recorded_pids: list[int] = []
    try:
        with pytest.raises((TimeoutError, subprocess.TimeoutExpired)):
            run_cli_bounded([sys.executable, "-B", "-c", script])
        assert pids_file.exists()
        recorded_pids = [int(x) for x in pids_file.read_text().strip().split(",") if x]
        assert len(recorded_pids) == 2
        child_alive = _pid_is_alive(recorded_pids[0])
        grand_alive = _pid_is_alive(recorded_pids[1])
        fds_after = _count_open_fds()
        assert not child_alive, "timed-out child must be terminated and reaped"
        assert not grand_alive, "timed-out process-group descendant must be terminated and reaped"
        assert fds_after <= fds_before + 1
    finally:
        if pids_file.exists() and not recorded_pids:
            recorded_pids = [int(x) for x in pids_file.read_text().strip().split(",") if x]
        _force_cleanup_pids(recorded_pids)


def test_run_cli_bounded_timeout_kills_45s_descendant_holding_inherited_pipes(
    monkeypatch,
    tmp_path,
) -> None:
    import sys
    import time

    import pytest

    from keeper_manifest_mcp_server.providers_gate import run_cli_bounded

    monkeypatch.setenv("KEEPER_MANIFEST_MCP_MAX_CONCURRENT_SUBPROCESSES", "1")
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")
    pids_file = tmp_path / "descendant-pipe-pids.txt"
    tmp_pids_file = tmp_path / "descendant-pipe-pids.tmp"
    script = (
        "import os, pathlib, subprocess, sys, time; "
        "grand = subprocess.Popen("
        "[sys.executable, '-B', '-c', 'import time; time.sleep(45)'], "
        "stdin=subprocess.DEVNULL, "
        "stdout=sys.stdout, "
        "stderr=sys.stderr"
        "); "
        f"tmp_p = pathlib.Path({str(tmp_pids_file)!r}); "
        f"dst_p = pathlib.Path({str(pids_file)!r}); "
        "tmp_p.write_text(f'{os.getpid()},{grand.pid}', encoding='utf-8'); "
        "os.replace(tmp_p, dst_p); "
        "time.sleep(45)"
    )
    recorded_pids: list[int] = []
    try:
        started = time.monotonic()
        with pytest.raises(TimeoutError):
            run_cli_bounded([sys.executable, "-B", "-c", script], timeout=1.0)
        elapsed = time.monotonic() - started
        assert elapsed < 5.0, f"timeout took {elapsed:.2f}s (descendant holding pipes may have blocked drain)"
        assert pids_file.exists(), "child did not record parent and descendant PIDs"
        recorded_pids = [int(x) for x in pids_file.read_text(encoding="utf-8").strip().split(",") if x]
        assert len(recorded_pids) == 2
        assert not _pid_is_alive(recorded_pids[0]), "timed-out parent process must be dead before return"
        assert not _pid_is_alive(recorded_pids[1]), "timed-out descendant holding pipes must be dead before return"

        # Concurrency slot must be released promptly after process-tree termination.
        follow_up = run_cli_bounded([sys.executable, "-B", "-c", "print('slot-free')"], timeout=5.0)
        assert follow_up.returncode == 0
        assert follow_up.stdout.strip() == "slot-free"
    finally:
        if pids_file.exists() and not recorded_pids:
            recorded_pids = [int(x) for x in pids_file.read_text(encoding="utf-8").strip().split(",") if x]
        _force_cleanup_pids(recorded_pids)


def test_run_cli_bounded_spawn_failure_releases_slot_and_enforces_concurrency_cap(
    monkeypatch,
    tmp_path,
) -> None:
    import sys
    import threading

    import pytest

    from keeper_manifest_mcp_server.providers_gate import run_cli_bounded

    monkeypatch.setenv("KEEPER_MANIFEST_MCP_MAX_CONCURRENT_SUBPROCESSES", "1")
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")

    fds_before = _count_open_fds()
    with pytest.raises(FileNotFoundError):
        run_cli_bounded([str(tmp_path / "nonexistent-km-binary")])
    assert _count_open_fds() <= fds_before + 1

    # Subsequent calls reuse the released slot and never exceed MAX_CONCURRENT_SUBPROCESSES=1.
    marker_dir = tmp_path / "slots"
    marker_dir.mkdir()
    worker_script = (
        "import os, pathlib, time; "
        f"d = pathlib.Path({str(marker_dir)!r}); "
        "p = d / f'live-{os.getpid()}'; "
        "p.write_text('1'); "
        "peak = len(list(d.glob('live-*'))); "
        "time.sleep(0.22); "
        "peak = max(peak, len(list(d.glob('live-*')))); "
        "p.unlink(missing_ok=True); "
        "print(peak)"
    )
    peaks: list[int] = []
    errors: list[BaseException] = []

    def _invoke() -> None:
        try:
            proc = run_cli_bounded([sys.executable, "-B", "-c", worker_script])
            peaks.append(int(proc.stdout.strip()))
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=_invoke) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)

    assert not errors, f"unexpected worker errors: {errors!r}"
    assert len(peaks) == 2
    assert max(peaks) == 1, f"expected peak simultaneous children <= 1, observed {max(peaks)}"


def test_km24_post_pipe_eof_cancellation_reaps_process_group_with_zero_asyncio_error_logs(
    monkeypatch,
    tmp_path,
) -> None:
    import asyncio
    import importlib
    import logging
    import sys
    import time

    import pytest

    from keeper_manifest_mcp_server import server as server_mod
    from keeper_manifest_mcp_server.providers_gate import run_cli_bounded

    km_validate_mod = importlib.import_module("keeper_manifest_mcp_server.tools.km_validate")

    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_MAX_CONCURRENT_SUBPROCESSES", "1")
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_SUBPROCESS_TIMEOUT_SECONDS", "10")

    manifest_slow = tmp_path / "slow.yaml"
    manifest_slow.write_text("schema: pam-environment.v1\nname: slow\n", encoding="utf-8")
    manifest_fast = tmp_path / "fast.yaml"
    manifest_fast.write_text("schema: pam-environment.v1\nname: fast\n", encoding="utf-8")

    asyncio_errors: list[logging.LogRecord] = []

    class _AsyncioErrCapture(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            if record.levelno >= logging.ERROR:
                asyncio_errors.append(record)

    asyncio_logger = logging.getLogger("asyncio")
    handler = _AsyncioErrCapture()
    asyncio_logger.addHandler(handler)

    modes = [False, True] if server_mod.FastMCP is not None else [True]
    all_spawned_pids: list[int] = []
    try:
        for use_stub in modes:
            mode_dir = tmp_path / ("stub" if use_stub else "guarded")
            mode_dir.mkdir()
            eof_ready = mode_dir / "post-eof-ready.txt"

            post_eof_script = (
                "import os, pathlib, subprocess, sys, time\n"
                "grand = subprocess.Popen(\n"
                "    [sys.executable, '-B', '-c', 'import time; time.sleep(6.0)'],\n"
                "    stdin=subprocess.DEVNULL,\n"
                "    stdout=subprocess.DEVNULL,\n"
                "    stderr=subprocess.DEVNULL,\n"
                ")\n"
                "sys.stdout.write('ok\\n')\n"
                "sys.stdout.flush()\n"
                "sys.stderr.flush()\n"
                "os.close(1)\n"
                "os.close(2)\n"
                f"pathlib.Path({str(eof_ready)!r}).write_text(f'{{os.getpid()}},{{grand.pid}}')\n"
                "time.sleep(4.0)\n"
            )

            def _routed_cli(cmd: list[str], **_kw):
                if cmd[-1].endswith("slow.yaml"):
                    return run_cli_bounded([sys.executable, "-B", "-c", post_eof_script])
                return run_cli_bounded([sys.executable, "-B", "-c", "print('valid')"])

            with pytest.MonkeyPatch.context() as mp:
                if use_stub:
                    mp.setattr(server_mod, "FastMCP", None)
                mp.setattr(km_validate_mod, "run_cli_bounded", _routed_cli)
                app = server_mod.create_server()

                async def _exercise_cancel() -> float:
                    active_task = asyncio.create_task(
                        app.call_tool(
                            "keeper-manifest.validate_manifest",
                            {"manifest_path": str(manifest_slow)},
                        )
                    )
                    deadline_ready = time.monotonic() + 2.0
                    while not eof_ready.exists() and time.monotonic() < deadline_ready:
                        await asyncio.sleep(0.01)
                    assert eof_ready.exists(), "child did not reach post-EOF sleep"
                    # Give parent selector a brief tick to process pipe EOF and enter post-EOF proc.wait.
                    await asyncio.sleep(0.05)

                    queued_task = asyncio.create_task(
                        app.call_tool(
                            "keeper-manifest.validate_manifest",
                            {"manifest_path": str(manifest_slow)},
                        )
                    )
                    await asyncio.sleep(0.03)

                    started_cancel = time.monotonic()
                    queued_task.cancel()
                    active_task.cancel()
                    for t in (queued_task, active_task):
                        with pytest.raises(BaseException):
                            await t
                    elapsed = time.monotonic() - started_cancel

                    # Slot must be released so a follow-up tool call succeeds immediately.
                    res_ok = await app.call_tool(
                        "keeper-manifest.validate_manifest",
                        {"manifest_path": str(manifest_fast)},
                    )
                    assert res_ok is not None
                    await asyncio.sleep(0.05)
                    return elapsed

                cancel_elapsed = asyncio.run(_exercise_cancel())
                assert cancel_elapsed < 0.5, f"post-EOF cancel blocked for {cancel_elapsed:.2f}s (mode stub={use_stub})"
                pids = [int(x) for x in eof_ready.read_text().strip().split(",") if x]
                all_spawned_pids.extend(pids)
                assert len(pids) == 2
                assert not _pid_is_alive(pids[0]), "post-EOF child was not reaped on cancel"
                assert not _pid_is_alive(pids[1]), "post-EOF grandchild was not reaped on cancel"

        assert asyncio_errors == [], (
            f"expected 0 asyncio ERROR log records on tool cancellation, saw: "
            f"{[r.getMessage() for r in asyncio_errors]}"
        )
    finally:
        asyncio_logger.removeHandler(handler)
        _force_cleanup_pids(all_spawned_pids)


def test_mcp_server_cli_disables_prefix_abbreviation(capsys) -> None:  # type: ignore[no-untyped-def]
    import pytest

    from keeper_manifest_mcp_server import server as server_mod

    with pytest.raises(SystemExit) as exc:
        server_mod.main(["--test-list"])
    assert exc.value.code == 2
    assert "unrecognized arguments: --test-list" in capsys.readouterr().err
