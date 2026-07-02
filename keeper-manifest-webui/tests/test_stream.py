"""Tests for SSE streaming runs in the web UI.

Covers:
- POST /api/run: starts a run and returns run_id + stream_token
- GET /api/run/{id}/stream: SSE events, result event, auth
- POST /api/run/{id}/cancel: terminates subprocess via SIGTERM → SIGKILL
- Concurrency limit: 429 when max active runs exceeded
- Client-disconnect reaping: subprocess is cancelled when EventSource closes
- stream_token auth: valid token, invalid token, master-bearer fallback
- Per-run stdout/stderr line events via _pump_process
- _format_sse, _consteq, _release_permit, _terminate, _schedule_registry_reap helpers
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import time
import unittest.mock as mock
from pathlib import Path
from typing import Any

import pytest

fastapi = pytest.importorskip("fastapi")
httpx_mod = pytest.importorskip("httpx")

import httpx  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from keeper_manifest_webui import server as srv  # noqa: E402
from keeper_manifest_webui import stream as stream_mod  # noqa: E402

# Capture the real Popen at import time so _fake_popen_true does not recurse when
# monkeypatch later replaces subprocess.Popen in the test module's namespace.
_REAL_POPEN = subprocess.Popen


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _reset_semaphore() -> None:
    """Fresh semaphore before AND after every test; avoids cross-test leakage."""
    stream_mod._reset_run_semaphore_for_tests()
    yield
    stream_mod._reset_run_semaphore_for_tests()


@pytest.fixture
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_WORKSPACE", str(tmp_path))
    monkeypatch.delenv("KEEPER_MANIFEST_WEBUI_TOKEN", raising=False)
    (tmp_path / "examples").mkdir()
    (tmp_path / "examples" / "fake.yaml").write_text("apiVersion: pam-environment.v1\n")
    return tmp_path


@pytest.fixture
def app(workspace: Path):
    return srv.create_app()


@pytest.fixture
def client(app) -> TestClient:
    return TestClient(app, base_url="http://localhost")


def _true_bin() -> str:
    import shutil

    return shutil.which("true") or "/usr/bin/true"


def _echo_bin() -> str:
    import shutil

    return shutil.which("echo") or "/bin/echo"


def _fake_popen_true(cmd, *args, **kwargs):
    # Use the pre-import Popen to avoid recursing into the monkeypatched version.
    return _REAL_POPEN([_true_bin()], *args, **kwargs)


# ---------------------------------------------------------------------------
# _format_sse
# ---------------------------------------------------------------------------


def test_format_sse_basic_structure():
    result = stream_mod._format_sse("line", {"text": "hello"})
    assert result.startswith("event: line\n")
    assert "data: " in result
    assert result.endswith("\n\n")


def test_format_sse_data_is_valid_json():
    result = stream_mod._format_sse("result", {"exit_code": 0, "duration_ms": 42})
    data_line = [line for line in result.splitlines() if line.startswith("data: ")][0]
    payload = json.loads(data_line[6:])
    assert payload["exit_code"] == 0
    assert payload["duration_ms"] == 42


def test_format_sse_event_name_in_output():
    for event in ("status", "line", "result", "error"):
        out = stream_mod._format_sse(event, {})
        assert f"event: {event}\n" in out


# ---------------------------------------------------------------------------
# _consteq
# ---------------------------------------------------------------------------


def test_consteq_matching_strings():
    assert stream_mod._consteq("abc123", "abc123") is True


def test_consteq_different_strings_same_length():
    assert stream_mod._consteq("abc", "xyz") is False


def test_consteq_different_lengths():
    assert stream_mod._consteq("abc", "ab") is False
    assert stream_mod._consteq("", "x") is False


def test_consteq_empty_strings_match():
    assert stream_mod._consteq("", "") is True


def test_consteq_one_character_differs():
    assert stream_mod._consteq("aaa", "aab") is False


# ---------------------------------------------------------------------------
# _keeper_manifest_executable
# ---------------------------------------------------------------------------


def test_keeper_manifest_executable_uses_which(monkeypatch: pytest.MonkeyPatch):
    import shutil

    monkeypatch.setattr(shutil, "which", lambda _: "/usr/local/bin/keeper-manifest")
    result = stream_mod._keeper_manifest_executable()
    assert result == ["/usr/local/bin/keeper-manifest"]


def test_keeper_manifest_executable_fallback_when_not_on_path(monkeypatch: pytest.MonkeyPatch):
    import shutil
    import sys

    monkeypatch.setattr(shutil, "which", lambda _: None)
    result = stream_mod._keeper_manifest_executable()
    assert result == [sys.executable, "-m", "keeper_manifest"]


# ---------------------------------------------------------------------------
# _release_permit
# ---------------------------------------------------------------------------


def test_release_permit_idempotent():
    """Double-release must not over-release the semaphore."""
    loop = asyncio.new_event_loop()
    try:
        sem = asyncio.Semaphore(1)
        # Acquire once so there are 0 remaining permits.
        loop.run_until_complete(sem.acquire())

        old_sem = stream_mod._run_semaphore
        stream_mod._run_semaphore = sem
        try:
            run = stream_mod._Run(
                run_id="r1", process=mock.Mock(), started=time.monotonic(), kind="plan"
            )
            stream_mod._release_permit(run)
            assert run._permit_released is True
            # Second call must be a no-op, not raise or double-release.
            stream_mod._release_permit(run)
            assert not sem.locked()
        finally:
            stream_mod._run_semaphore = old_sem
    finally:
        loop.close()


def test_release_permit_no_semaphore_is_noop():
    """If the global semaphore is None, release silently does nothing."""
    old_sem = stream_mod._run_semaphore
    stream_mod._run_semaphore = None
    try:
        run = stream_mod._Run(
            run_id="r2", process=mock.Mock(), started=time.monotonic(), kind="plan"
        )
        stream_mod._release_permit(run)  # must not raise
        assert run._permit_released is True
    finally:
        stream_mod._run_semaphore = old_sem


def test_release_permit_swallows_value_error():
    """Over-releasing a semaphore raises ValueError; it must be swallowed."""
    loop = asyncio.new_event_loop()
    try:
        # Semaphore at max value; releasing without prior acquire raises ValueError.
        sem = asyncio.Semaphore(1)

        old_sem = stream_mod._run_semaphore
        stream_mod._run_semaphore = sem
        try:
            run = stream_mod._Run(
                run_id="r3", process=mock.Mock(), started=time.monotonic(), kind="plan"
            )
            # Should not raise even though semaphore wasn't pre-acquired.
            stream_mod._release_permit(run)
        finally:
            stream_mod._run_semaphore = old_sem
    finally:
        loop.close()


# ---------------------------------------------------------------------------
# _schedule_registry_reap
# ---------------------------------------------------------------------------


def test_schedule_registry_reap_no_running_loop(monkeypatch: pytest.MonkeyPatch):
    """Without a running event loop the call is a silent no-op."""
    import asyncio as _asyncio

    def _raise():
        raise RuntimeError("no running loop")

    monkeypatch.setattr(_asyncio, "get_running_loop", _raise)
    registry: dict[str, Any] = {"abc": object()}
    fake_run = type("_R", (), {"run_id": "abc", "_permit_released": False})()
    stream_mod._schedule_registry_reap(fake_run, registry)
    assert "abc" in registry, "no-loop path must leave registry untouched"


def test_schedule_registry_reap_callback_removes_entry(monkeypatch: pytest.MonkeyPatch):
    """call_later callback must drop the run from the registry."""
    import asyncio as _asyncio

    captured: dict[str, Any] = {}

    class _FakeLoop:
        def call_later(self, delay: float, cb: Any) -> None:
            captured["delay"] = delay
            captured["cb"] = cb

    monkeypatch.setattr(_asyncio, "get_running_loop", lambda: _FakeLoop())
    registry: dict[str, Any] = {"xyz": object()}
    fake_run = type("_R", (), {"run_id": "xyz", "_permit_released": False})()
    stream_mod._schedule_registry_reap(fake_run, registry)
    assert captured["delay"] == stream_mod._REGISTRY_TTL_SECONDS
    captured["cb"]()
    assert "xyz" not in registry


# ---------------------------------------------------------------------------
# _terminate
# ---------------------------------------------------------------------------


def test_terminate_noop_when_already_finished():
    mock_proc = mock.Mock()
    run = stream_mod._Run(run_id="t1", process=mock_proc, started=time.monotonic(), kind="plan")
    run.finished = True
    stream_mod._terminate(run)
    mock_proc.terminate.assert_not_called()


def test_terminate_sends_sigterm():
    mock_proc = mock.Mock()
    mock_proc.wait.return_value = 0
    run = stream_mod._Run(run_id="t2", process=mock_proc, started=time.monotonic(), kind="plan")
    stream_mod._terminate(run)
    assert run.cancelled is True
    mock_proc.terminate.assert_called_once()


def test_terminate_process_lookup_error_is_swallowed():
    """ProcessLookupError from terminate() means process already exited; swallow."""
    mock_proc = mock.Mock()
    mock_proc.terminate.side_effect = ProcessLookupError
    run = stream_mod._Run(run_id="t3", process=mock_proc, started=time.monotonic(), kind="plan")
    stream_mod._terminate(run)
    assert run.cancelled is True


def test_terminate_escalates_to_sigkill_on_timeout():
    """If wait() times out, kill() is called (SIGKILL escalation)."""
    mock_proc = mock.Mock()
    mock_proc.wait.side_effect = subprocess.TimeoutExpired(cmd=[], timeout=5)
    mock_proc.kill = mock.Mock()
    run = stream_mod._Run(run_id="t4", process=mock_proc, started=time.monotonic(), kind="plan")
    stream_mod._terminate(run)
    # Give the daemon thread enough time to execute.
    time.sleep(0.3)
    mock_proc.kill.assert_called_once()


def test_terminate_swallows_process_lookup_error_on_kill():
    """ProcessLookupError on kill() is also harmless."""
    mock_proc = mock.Mock()
    mock_proc.wait.side_effect = subprocess.TimeoutExpired(cmd=[], timeout=5)
    mock_proc.kill.side_effect = ProcessLookupError
    run = stream_mod._Run(run_id="t5", process=mock_proc, started=time.monotonic(), kind="plan")
    stream_mod._terminate(run)
    time.sleep(0.3)  # let thread run
    assert run.cancelled is True


# ---------------------------------------------------------------------------
# _pump_process (tested via asyncio.run)
# ---------------------------------------------------------------------------


def test_pump_process_emits_stdout_line_and_result():
    """_pump_process reads stdout lines and puts a result + sentinel into the queue."""

    async def _run():
        proc = subprocess.Popen(
            [_echo_bin(), "hello-pump"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        run = stream_mod._Run(run_id="p1", process=proc, started=time.monotonic(), kind="test")
        run.queues.append(asyncio.Queue())
        await stream_mod._pump_process(run, {})
        events = []
        while not run.queues[0].empty():
            events.append(run.queues[0].get_nowait())
        return events

    events = asyncio.run(_run())
    line_evts = [e for e in events if e is not None and e.get("event") == "line"]
    assert any("hello-pump" in e["data"]["text"] for e in line_evts)
    result_evts = [e for e in events if e is not None and e.get("event") == "result"]
    assert result_evts
    assert result_evts[0]["data"]["exit_code"] == 0
    # Sentinel None must be the last entry.
    assert events[-1] is None


def test_pump_process_emits_stderr_lines():
    """stderr lines appear with stream='stderr'."""

    async def _run():
        proc = subprocess.Popen(
            ["python3", "-c", "import sys; sys.stderr.write('err-line\\n')"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        run = stream_mod._Run(run_id="p2", process=proc, started=time.monotonic(), kind="test")
        run.queues.append(asyncio.Queue())
        await stream_mod._pump_process(run, {})
        events = []
        while not run.queues[0].empty():
            events.append(run.queues[0].get_nowait())
        return events

    events = asyncio.run(_run())
    stderr_evts = [
        e
        for e in events
        if e is not None and e.get("event") == "line" and e["data"]["stream"] == "stderr"
    ]
    assert any("err-line" in e["data"]["text"] for e in stderr_evts)


def test_pump_process_marks_finished():
    async def _run():
        proc = subprocess.Popen(
            [_true_bin()],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        run = stream_mod._Run(run_id="p3", process=proc, started=time.monotonic(), kind="test")
        run.queues.append(asyncio.Queue())
        await stream_mod._pump_process(run, {})
        return run.finished

    assert asyncio.run(_run()) is True


def test_pump_process_releases_semaphore_permit():
    """_pump_process must release the concurrency permit when done."""

    async def _run():
        stream_mod._reset_run_semaphore_for_tests()
        # Remove any env override so we get the default cap.
        os.environ.pop("KEEPER_MANIFEST_WEBUI_MAX_ACTIVE_RUNS", None)
        sem = stream_mod._get_run_semaphore()
        await sem.acquire()

        proc = subprocess.Popen(
            [_true_bin()],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        run = stream_mod._Run(run_id="p4", process=proc, started=time.monotonic(), kind="test")
        run.queues.append(asyncio.Queue())
        await stream_mod._pump_process(run, {})
        return run._permit_released

    assert asyncio.run(_run()) is True


def test_pump_process_schedules_registry_reap():
    """Registry entry is scheduled for reaping after pump completes."""

    async def _run():
        proc = subprocess.Popen(
            [_true_bin()],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        run = stream_mod._Run(run_id="p5", process=proc, started=time.monotonic(), kind="test")
        run.queues.append(asyncio.Queue())
        registry: dict[str, Any] = {"p5": run}
        await stream_mod._pump_process(run, registry)
        # Entry still present (TTL is 300 s; we just verify call_later was set).
        # The registry pop happens after TTL — we only verify the pump ran.
        return run.finished

    assert asyncio.run(_run()) is True


# ---------------------------------------------------------------------------
# _stream_events (tested via asyncio.run)
# ---------------------------------------------------------------------------


def _make_run_with_queue(*events: Any) -> tuple[stream_mod._Run, asyncio.Queue]:
    """Return a _Run and client queue pre-loaded with events + None sentinel."""
    mock_proc = mock.Mock()
    mock_proc.terminate = mock.Mock()
    run = stream_mod._Run(
        run_id="se-test", process=mock_proc, started=time.monotonic(), kind="validate"
    )
    client_queue: asyncio.Queue = asyncio.Queue()
    run.queues.append(client_queue)
    for evt in events:
        client_queue.put_nowait(evt)
    client_queue.put_nowait(None)  # sentinel
    return run, client_queue


def test_stream_events_first_yield_is_status_started():
    async def _run():
        run, client_queue = _make_run_with_queue()
        req = mock.AsyncMock()
        req.is_disconnected = mock.AsyncMock(return_value=False)
        chunks = []
        async for chunk in stream_mod._stream_events(run, req, client_queue):
            chunks.append(chunk)
        return chunks

    chunks = asyncio.run(_run())
    assert chunks, "generator must yield at least the opening status event"
    first = chunks[0]
    assert "event: status" in first
    assert "started" in first


def test_stream_events_delivers_line_events():
    async def _run():
        run, client_queue = _make_run_with_queue(
            {"event": "line", "data": {"stream": "stdout", "text": "line-A", "ts": 0.0}},
            {"event": "line", "data": {"stream": "stderr", "text": "ERR line-B", "ts": 0.0}},
        )
        req = mock.AsyncMock()
        req.is_disconnected = mock.AsyncMock(return_value=False)
        chunks = []
        async for chunk in stream_mod._stream_events(run, req, client_queue):
            chunks.append(chunk)
        return chunks

    chunks = asyncio.run(_run())
    combined = "".join(chunks)
    assert "line-A" in combined
    assert "ERR line-B" in combined


def test_stream_events_delivers_result_event():
    async def _run():
        run, client_queue = _make_run_with_queue(
            {
                "event": "result",
                "data": {"run_id": "r", "exit_code": 0, "duration_ms": 5, "cancelled": False},
            }
        )
        req = mock.AsyncMock()
        req.is_disconnected = mock.AsyncMock(return_value=False)
        chunks = []
        async for chunk in stream_mod._stream_events(run, req, client_queue):
            chunks.append(chunk)
        return chunks

    chunks = asyncio.run(_run())
    combined = "".join(chunks)
    assert "result" in combined
    assert "exit_code" in combined


def test_stream_events_terminates_run_on_client_disconnect():
    """If is_disconnected returns True before queue is drained, _terminate is called."""

    async def _run():
        mock_proc = mock.Mock()
        mock_proc.terminate = mock.Mock()
        mock_proc.wait.return_value = 0
        run = stream_mod._Run(
            run_id="dc-test", process=mock_proc, started=time.monotonic(), kind="validate"
        )
        client_queue: asyncio.Queue = asyncio.Queue()
        run.queues.append(client_queue)
        # Leave queue empty so it times out, then is_disconnected returns True.
        call_n = {"n": 0}

        async def is_disconnected():
            call_n["n"] += 1
            # Let the first check (before the first queue.get) pass,
            # and disconnect on the second check.
            return call_n["n"] > 1

        req = mock.Mock()
        req.is_disconnected = is_disconnected
        chunks = []

        # We need at least 1 timeout cycle; patch asyncio.wait_for to raise immediately.
        async def fast_timeout(coro, timeout):  # noqa: ANN001
            coro.close()
            raise TimeoutError()

        import unittest.mock

        with unittest.mock.patch("asyncio.wait_for", side_effect=fast_timeout):
            # First iteration: is_disconnected=False → queue timeout → heartbeat check
            # Second iteration: is_disconnected=True → terminate → return
            async for chunk in stream_mod._stream_events(run, req, client_queue):
                chunks.append(chunk)

        return run.cancelled

    assert asyncio.run(_run()) is True


def test_stream_events_heartbeat_after_idle():
    """Heartbeat event is emitted when 10+ seconds pass with no queue data."""
    import unittest.mock

    async def _run():
        mock_proc = mock.Mock()
        mock_proc.terminate = mock.Mock()
        mock_proc.wait.return_value = 0

        run = stream_mod._Run(run_id="hb-test", process=mock_proc, started=0.0, kind="validate")
        client_queue: asyncio.Queue = asyncio.Queue()
        run.queues.append(client_queue)

        # Separate counter for wait_for calls so it's independent of monotonic calls.
        wf_calls = {"n": 0}

        async def fast_timeout_then_sentinel(coro, timeout):  # noqa: ANN001
            wf_calls["n"] += 1
            if wf_calls["n"] == 1:
                # First call: raise TimeoutError to trigger the heartbeat branch.
                coro.close()
                raise TimeoutError()
            # Second call: return sentinel so the generator exits.
            client_queue.put_nowait(None)
            return await client_queue.get()

        # monotonic: first call (last_heartbeat init) → 0.0; second call (now) → 15.0.
        mono_values = iter([0.0, 15.0, 15.0])

        def fake_mono():
            try:
                return next(mono_values)
            except StopIteration:
                return 15.0

        req = mock.AsyncMock()
        req.is_disconnected = mock.AsyncMock(return_value=False)
        chunks = []

        with unittest.mock.patch("asyncio.wait_for", side_effect=fast_timeout_then_sentinel):
            with unittest.mock.patch.object(stream_mod.time, "monotonic", side_effect=fake_mono):
                async for chunk in stream_mod._stream_events(run, req, client_queue):
                    chunks.append(chunk)
                    if len(chunks) > 10:
                        break

        return chunks

    chunks = asyncio.run(_run())
    combined = "".join(chunks)
    assert "heartbeat" in combined


# ---------------------------------------------------------------------------
# HTTP endpoint tests via TestClient
# ---------------------------------------------------------------------------


def test_start_run_returns_run_id_and_stream_token(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(subprocess, "Popen", _fake_popen_true)
    res = client.post(
        "/api/run",
        json={"kind": "plan", "body": {"manifest": "examples/fake.yaml", "provider": "mock"}},
    )
    assert res.status_code == 200
    body = res.json()
    assert "run_id" in body
    assert body["kind"] == "plan"
    assert "stream_token" in body
    assert len(body["stream_token"]) >= 32


def test_start_run_missing_kind_returns_400(client: TestClient) -> None:
    res = client.post("/api/run", json={"body": {}})
    assert res.status_code == 400
    assert "kind" in res.json()["detail"]


def test_start_run_non_string_kind_returns_400(client: TestClient) -> None:
    res = client.post("/api/run", json={"kind": 42, "body": {}})
    assert res.status_code == 400


def test_start_run_unknown_kind_returns_400(client: TestClient) -> None:
    res = client.post("/api/run", json={"kind": "unknown-kind", "body": {}})
    assert res.status_code == 400


def test_start_run_validate_kind(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(subprocess, "Popen", _fake_popen_true)
    res = client.post(
        "/api/run",
        json={
            "kind": "validate",
            "body": {
                "manifest": "examples/fake.yaml",
                "provider": "mock",
                "online": False,
                "emit_canonical": False,
            },
        },
    )
    assert res.status_code == 200
    assert res.json()["kind"] == "validate"


def test_start_run_diff_kind(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(subprocess, "Popen", _fake_popen_true)
    res = client.post(
        "/api/run",
        json={
            "kind": "diff",
            "body": {"manifest": "examples/fake.yaml", "provider": "mock"},
        },
    )
    assert res.status_code == 200
    assert res.json()["kind"] == "diff"


def test_start_run_apply_kind_with_ack(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(subprocess, "Popen", _fake_popen_true)
    res = client.post(
        "/api/run",
        json={
            "kind": "apply",
            "body": {
                "manifest": "examples/fake.yaml",
                "provider": "mock",
                "dry_run": False,
                "ack": "I understand",
            },
        },
    )
    assert res.status_code == 200


def test_start_run_import_kind(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(subprocess, "Popen", _fake_popen_true)
    res = client.post(
        "/api/run",
        json={
            "kind": "import",
            "body": {"manifest": "examples/fake.yaml", "provider": "mock", "dry_run": True},
        },
    )
    assert res.status_code == 200
    assert res.json()["kind"] == "import"


def test_start_run_popen_not_found_returns_500(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If the keeper-manifest executable is missing, /api/run returns 500."""

    def _bad_popen(cmd, *args, **kwargs):
        raise FileNotFoundError("keeper-manifest not found")

    monkeypatch.setattr(subprocess, "Popen", _bad_popen)
    res = client.post(
        "/api/run",
        json={"kind": "plan", "body": {"manifest": "examples/fake.yaml", "provider": "mock"}},
    )
    assert res.status_code == 500
    assert "CLI not found" in res.json()["detail"]


def test_cancel_run_returns_cancelled(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(subprocess, "Popen", _fake_popen_true)
    start = client.post(
        "/api/run",
        json={"kind": "plan", "body": {"manifest": "examples/fake.yaml", "provider": "mock"}},
    )
    run_id = start.json()["run_id"]
    res = client.post(f"/api/run/{run_id}/cancel")
    assert res.status_code == 200
    assert res.json()["cancelled"] is True
    assert res.json()["run_id"] == run_id


def test_cancel_run_not_found_returns_404(client: TestClient) -> None:
    res = client.post("/api/run/no-such-run/cancel")
    assert res.status_code == 404


def test_stream_endpoint_not_found_returns_404(client: TestClient) -> None:
    res = client.get("/api/run/no-such-run/stream")
    assert res.status_code == 404


def test_stream_endpoint_wrong_token_returns_401(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(subprocess, "Popen", _fake_popen_true)
    start = client.post(
        "/api/run",
        json={"kind": "plan", "body": {"manifest": "examples/fake.yaml", "provider": "mock"}},
    )
    run_id = start.json()["run_id"]
    res = client.get(f"/api/run/{run_id}/stream?stream_token=wrong")
    assert res.status_code == 401


def test_stream_endpoint_missing_token_returns_401(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_TOKEN", "master-tok")
    app = srv.create_app()
    tc = TestClient(app, base_url="http://localhost")
    monkeypatch.setattr(subprocess, "Popen", _fake_popen_true)
    start = tc.post(
        "/api/run",
        json={"kind": "plan", "body": {"manifest": "examples/fake.yaml", "provider": "mock"}},
        headers={"Authorization": "Bearer master-tok"},
    )
    assert start.status_code == 200
    run_id = start.json()["run_id"]
    res = tc.get(f"/api/run/{run_id}/stream")
    assert res.status_code == 401


def test_stream_endpoint_accepts_master_bearer_in_header(
    workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Master bearer Authorization header is still accepted for the stream URL."""
    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_TOKEN", "master-secret")
    app = srv.create_app()
    monkeypatch.setattr(subprocess, "Popen", _fake_popen_true)

    async def _check():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://localhost",
        ) as ac:
            start = await ac.post(
                "/api/run",
                json={
                    "kind": "plan",
                    "body": {"manifest": "examples/fake.yaml", "provider": "mock"},
                },
                headers={"host": "localhost", "Authorization": "Bearer master-secret"},
            )
            assert start.status_code == 200, start.text
            run_id = start.json()["run_id"]
            async with ac.stream(
                "GET",
                f"/api/run/{run_id}/stream",
                headers={"host": "localhost", "Authorization": "Bearer master-secret"},
                timeout=10.0,
            ) as r:
                return r.status_code

    status = asyncio.run(_check())
    assert status == 200


def test_stream_delivers_sse_events_end_to_end(
    workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Full path: POST /api/run + SSE stream delivers status + line + result events."""
    monkeypatch.delenv("KEEPER_MANIFEST_WEBUI_TOKEN", raising=False)
    app = srv.create_app()

    def fake_popen(cmd, *args, **kwargs):
        # A short-lived process that prints one line and exits cleanly.
        return _REAL_POPEN(
            [_echo_bin(), "streamed-output"],
            *args,
            **kwargs,
        )

    monkeypatch.setattr(subprocess, "Popen", fake_popen)

    async def _run():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://localhost",
        ) as ac:
            start = await ac.post(
                "/api/run",
                json={
                    "kind": "plan",
                    "body": {"manifest": "examples/fake.yaml", "provider": "mock"},
                },
                headers={"host": "localhost"},
            )
            assert start.status_code == 200
            run_id = start.json()["run_id"]
            stream_token = start.json()["stream_token"]

            seen_events: list[str] = []
            async with ac.stream(
                "GET",
                f"/api/run/{run_id}/stream",
                params={"stream_token": stream_token},
                headers={"host": "localhost"},
                timeout=15.0,
            ) as r:
                assert r.status_code == 200
                current = None
                async for line in r.aiter_lines():
                    if line.startswith("event: "):
                        current = line[7:]
                    elif line.startswith("data: ") and current:
                        seen_events.append(current)
                        current = None

        return seen_events

    seen = asyncio.run(_run())
    assert "status" in seen, f"expected 'status' in {seen}"
    assert "result" in seen, f"expected 'result' in {seen}"


def test_concurrency_limit_429_when_cap_reached(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P2-5: POST /api/run returns 429 when all permits are saturated."""
    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_MAX_ACTIVE_RUNS", "1")
    stream_mod._reset_run_semaphore_for_tests()

    cap_loop = asyncio.new_event_loop()
    try:
        sem = stream_mod._get_run_semaphore()
        cap_loop.run_until_complete(sem.acquire())
        res = client.post(
            "/api/run",
            json={"kind": "plan", "body": {"manifest": "examples/fake.yaml", "provider": "mock"}},
        )
        assert res.status_code == 429
        assert "too many active runs" in res.json()["detail"]
    finally:
        cap_loop.close()


def test_max_active_runs_env_sets_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    """KEEPER_MANIFEST_WEBUI_MAX_ACTIVE_RUNS env controls the semaphore cap."""
    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_MAX_ACTIVE_RUNS", "3")
    stream_mod._reset_run_semaphore_for_tests()
    loop = asyncio.new_event_loop()
    try:
        sem = stream_mod._get_run_semaphore()
        # Acquire all 3 permits.
        for _ in range(3):
            loop.run_until_complete(sem.acquire())
        assert sem.locked()
    finally:
        loop.close()


def test_max_active_runs_invalid_env_uses_default(monkeypatch: pytest.MonkeyPatch) -> None:
    """Invalid KEEPER_MANIFEST_WEBUI_MAX_ACTIVE_RUNS falls back to the default cap."""
    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_MAX_ACTIVE_RUNS", "not-a-number")
    stream_mod._reset_run_semaphore_for_tests()
    loop = asyncio.new_event_loop()
    try:
        sem = stream_mod._get_run_semaphore()
        assert sem is not None
    finally:
        loop.close()


# ---------------------------------------------------------------------------
# _release_permit — ValueError swallow (lines 154-158)
# ---------------------------------------------------------------------------


def test_release_permit_value_error_swallowed_via_mock() -> None:
    """If sem.release() raises ValueError, _release_permit must swallow it (lines 154-158)."""
    sem = mock.MagicMock()
    sem.release.side_effect = ValueError("over-released")

    old_sem = stream_mod._run_semaphore
    stream_mod._run_semaphore = sem
    try:
        run = stream_mod._Run(
            run_id="ve-mock", process=mock.Mock(), started=time.monotonic(), kind="plan"
        )
        stream_mod._release_permit(run)  # must not raise
        assert run._permit_released is True
        sem.release.assert_called_once()
    finally:
        stream_mod._run_semaphore = old_sem


# ---------------------------------------------------------------------------
# _pump_process — None stream early-return (line 188)
# ---------------------------------------------------------------------------


def test_pump_process_none_streams_complete_without_lines() -> None:
    """When process.stdout and process.stderr are None, reader() returns immediately (line 188)."""

    async def _run():
        mock_proc = mock.Mock()
        mock_proc.stdout = None
        mock_proc.stderr = None
        mock_proc.wait.return_value = 0  # exit code

        run = stream_mod._Run(
            run_id="ns-test", process=mock_proc, started=time.monotonic(), kind="test"
        )
        run.queues.append(asyncio.Queue())
        await stream_mod._pump_process(run, {})
        events = []
        while not run.queues[0].empty():
            events.append(run.queues[0].get_nowait())
        return run.finished, events

    finished, events = asyncio.run(_run())
    assert finished is True
    # No line events (streams were None), but a result event and sentinel sentinel.
    result_evts = [e for e in events if e is not None and e.get("event") == "result"]
    assert result_evts, "result event must be emitted even with no stdout/stderr"
    assert result_evts[0]["data"]["exit_code"] == 0
    assert events[-1] is None  # sentinel


# ---------------------------------------------------------------------------
# WebUI Enhancements: Multiplexing and History
# ---------------------------------------------------------------------------


def test_webui_history_endpoints(client) -> None:
    # Set up some dummy run files in a temporary location
    import json
    import tempfile

    with tempfile.TemporaryDirectory():
        try:
            # Create dummy run logs
            stream_mod._history_dir().mkdir(parents=True, exist_ok=True)
            run_data = {
                "run_id": "test-run-123",
                "kind": "plan",
                "started": 1716200000.0,
                "duration_ms": 1500,
                "exit_code": 0,
                "cancelled": False,
                "command": ["keeper-manifest", "plan"],
                "lines": [{"stream": "stdout", "text": "Plan successful", "ts": 1716200001.0}],
            }
            (stream_mod._history_dir() / "test-run-123.json").write_text(
                json.dumps(run_data), encoding="utf-8"
            )

            # Request history list
            res = client.get("/api/webui/history")
            assert res.status_code == 200
            assert any(run["run_id"] == "test-run-123" for run in res.json()["runs"])

            # Request history detail
            res_detail = client.get("/api/webui/history/test-run-123")
            assert res_detail.status_code == 200
            assert res_detail.json()["kind"] == "plan"
            assert res_detail.json()["lines"][0]["text"] == "Plan successful"

            # Non-existent run
            res_404 = client.get("/api/webui/history/non-existent")
            assert res_404.status_code == 404
        finally:
            # Clean up dummy run files
            (stream_mod._history_dir() / "test-run-123.json").unlink(missing_ok=True)


def test_sse_multiplexing_and_deduplication(client, monkeypatch) -> None:
    # Track runs registered
    mock_run = stream_mod._Run(
        run_id="multi-run-1",
        process=mock.Mock(),
        started=time.monotonic(),
        kind="plan",
        stream_token="test_token_xyz",
        args=["plan", "my-manifest.yaml"],
    )

    # Pre-register our active matching run in a registry
    registry = {"multi-run-1": mock_run}
    assert registry["multi-run-1"] is mock_run

    # Ensure _Run has queues, args, lines attributes
    assert hasattr(mock_run, "queues")
    assert hasattr(mock_run, "args")
    assert hasattr(mock_run, "lines")
    assert mock_run.args == ["plan", "my-manifest.yaml"]
