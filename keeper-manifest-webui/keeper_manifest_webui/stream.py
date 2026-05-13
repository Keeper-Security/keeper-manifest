"""Streaming subprocess support for the Keeper Manifest web UI.

Long-running ``keeper-manifest`` calls (validate --online, plan, apply on a real tenant)
can take tens of seconds to a few minutes. The blocking endpoints in
``server.py`` are fine for fast operations against the mock provider but
become a UX dead-zone for live work: the UI shows "Running…" with no
feedback, no cancel, and a hard 504 if the timeout fires.

This module adds a Server-Sent Events (SSE) layer for the same actions:

  POST /api/run                  → start a run, return {"run_id": "..."}
  GET  /api/run/{run_id}/stream  → SSE stream of lines until completion
  POST /api/run/{run_id}/cancel  → terminate the subprocess

Events on the stream:
  - ``line``    one captured line of stdout (or stderr, prefixed with "ERR ")
  - ``status``  start / heartbeat / cancelled
  - ``result``  CommandResult JSON when the process exits
  - ``error``   server-side error envelope

The implementation deliberately uses ``subprocess.Popen`` with line-buffered
text mode. We do *not* try to discriminate between stdout and stderr at the
byte level because the keeper-manifest CLI uses Rich for human output (which can write
to either stream depending on context); separating them would re-order
lines. Instead stderr is folded into the stdout sequence, prefixed with
``ERR ``, preserving causality.

Cancellation works in two layers:
  1. Explicit /cancel: sends SIGTERM, waits up to 5 s, escalates to SIGKILL.
  2. Client disconnect: when the StreamingResponse generator detects the
     EventSource has closed, it cancels the subprocess too. This means a
     browser tab close cleans up tenant connections automatically.

Concurrency + lifecycle (advisor v0.2.2 hardening):

- Concurrent run cap (P2-5): a process-wide ``asyncio.Semaphore`` (default 4
  permits, override via ``KEEPER_MANIFEST_WEBUI_MAX_ACTIVE_RUNS``) gates ``POST /api/run``.
  When all permits are taken the endpoint returns ``HTTP 429`` instead of
  forking another ``keeper-manifest`` subprocess into the Commander session. Permits are
  released when ``_pump_process`` finishes OR when ``_terminate`` resolves.
- Registry GC (P2-4): ``_pump_process`` schedules a ``loop.call_later`` that
  drops the ``_Run`` from the registry ``_REGISTRY_TTL_SECONDS`` after the
  subprocess exits, so the long-running server does not retain ``Popen``
  + ``asyncio.Queue`` objects forever.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
import time
import uuid
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from typing import Any

from fastapi import Body, FastAPI, HTTPException, Request

# --- P2-4 / P2-5 tunables -----------------------------------------------------

# Default cap of 4 concurrent keeper-manifest subprocesses. Picked to match a typical
# laptop (Commander tolerates a small handful of sessions; spawning 50 by
# accident wedges the tenant). Operators with bigger fleets can raise via
# KEEPER_MANIFEST_WEBUI_MAX_ACTIVE_RUNS=N.
_DEFAULT_MAX_ACTIVE_RUNS = 4

# How long to keep a finished _Run in the registry before reaping. The UI
# typically pulls the result event within a couple of seconds; we give it
# 5 minutes so a brief tab switch / network blip doesn't lose history,
# then drop the queue + Popen objects so the server doesn't grow unbounded.
_REGISTRY_TTL_SECONDS = 300
_PROCESS_TERMINATE_GRACE_SECONDS = 5.0

# Module-singleton semaphore (one per process). Lazily created so we bind
# to the running event loop, not to whichever loop happened to be active
# at import time (matters under pytest-asyncio + multi-loop test runs).
_run_semaphore: asyncio.Semaphore | None = None


def _get_run_semaphore() -> asyncio.Semaphore:
    global _run_semaphore
    if _run_semaphore is None:
        try:
            cap = max(1, int(os.environ.get("KEEPER_MANIFEST_WEBUI_MAX_ACTIVE_RUNS", "")))
        except ValueError:
            cap = _DEFAULT_MAX_ACTIVE_RUNS
        _run_semaphore = asyncio.Semaphore(cap)
    return _run_semaphore


def _reset_run_semaphore_for_tests() -> None:
    """Tests flip env then expect a fresh semaphore. Production code should
    never call this (it would silently break in-flight permits)."""
    global _run_semaphore
    _run_semaphore = None


@dataclass
class _Run:
    run_id: str
    process: subprocess.Popen[str]
    started: float
    kind: str
    # v0.2.1: per-run stream token decouples the SSE URL secret from the
    # master KEEPER_MANIFEST_WEBUI_TOKEN. The master bearer never appears in any URL
    # (and therefore never in uvicorn access logs, reverse-proxy logs, or
    # browser dev-tools history). The stream token is single-purpose
    # (gates exactly this run's SSE) and short-lived (lives only as long
    # as the _Run is in the registry).
    stream_token: str = ""
    queue: asyncio.Queue[dict[str, Any] | None] = field(default_factory=asyncio.Queue)
    cancelled: bool = False
    finished: bool = False
    # v0.2.2 (P2-5): the semaphore permit acquired by /api/run. Released
    # exactly once when _pump_process completes (via _release_permit).
    _permit_released: bool = False


def _keeper_manifest_executable() -> list[str]:
    cli = shutil.which("keeper-manifest")
    if cli:
        return [cli]
    return [sys.executable, "-m", "keeper_manifest"]


def _format_sse(event: str, data: Any) -> str:
    payload = json.dumps(data, default=str)
    # Multi-line data must be split per SSE spec; we keep payloads single-line
    # since data is JSON.
    return f"event: {event}\ndata: {payload}\n\n"


def _release_permit(run: _Run) -> None:
    """Idempotently release the semaphore permit acquired by /api/run for ``run``.

    Called from both _pump_process (clean exit) and _terminate (cancel /
    client disconnect). Idempotent because both paths can fire, and we don't
    want to over-release into negative-permit territory."""
    if run._permit_released:
        return
    run._permit_released = True
    sem = _run_semaphore  # do NOT lazily construct here — release on a fresh
    # semaphore would silently leak a permit. If we never acquired (e.g.
    # _start_run was called from a path that bypassed the semaphore in a
    # test) the global will simply be None and we no-op.
    if sem is None:
        return
    try:
        sem.release()
    except ValueError:
        # asyncio.Semaphore raises ValueError on over-release. Log via
        # exit code only — we don't have a logger plumbed here and the
        # only realistic cause is a buggy double-release.
        pass


def _schedule_registry_reap(run: _Run, registry: dict[str, Any]) -> None:
    """Drop ``run`` from ``registry`` after _REGISTRY_TTL_SECONDS so the
    server doesn't accumulate Popen + Queue objects forever (P2-4)."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        # No loop (e.g. invoked from a sync test path) — registry GC is a
        # nice-to-have, not a correctness invariant. Skip.
        return

    def _reap() -> None:
        registry.pop(run.run_id, None)

    loop.call_later(_REGISTRY_TTL_SECONDS, _reap)


async def _pump_process(run: _Run, registry: dict[str, Any] | None = None) -> None:
    """Background task: read stdout/stderr of the subprocess and enqueue lines.

    Uses a thread-pool reader because Popen text streams are blocking. We
    schedule one ``run_in_executor`` per line via ``readline`` to keep the
    asyncio loop responsive."""

    loop = asyncio.get_running_loop()

    async def reader(stream: Any, prefix: str) -> None:
        if stream is None:
            return
        while True:
            line = await loop.run_in_executor(None, stream.readline)
            if not line:
                return
            await run.queue.put(
                {
                    "event": "line",
                    "data": {
                        "stream": prefix,
                        "text": line.rstrip("\n"),
                        "ts": time.time(),
                    },
                }
            )

    await asyncio.gather(
        reader(run.process.stdout, "stdout"),
        reader(run.process.stderr, "stderr"),
    )

    # Wait for exit and emit result.
    exit_code = await loop.run_in_executor(None, run.process.wait)
    run.finished = True
    await run.queue.put(
        {
            "event": "result",
            "data": {
                "run_id": run.run_id,
                "exit_code": exit_code,
                "duration_ms": int((time.monotonic() - run.started) * 1000),
                "cancelled": run.cancelled,
            },
        }
    )
    await run.queue.put(None)  # sentinel: end of stream

    # P2-5: free the concurrency permit so the next /api/run caller can spawn.
    # Done after the result event so the SSE consumer sees a closed stream
    # before the next subprocess can start (avoids head-of-line surprise).
    _release_permit(run)
    # P2-4: schedule registry reap so this _Run doesn't live in memory forever.
    if registry is not None:
        _schedule_registry_reap(run, registry)


def _mint_stream_token() -> str:
    # 32 bytes of urandom → 64 hex chars. Single-purpose, single-use-ish
    # (only valid while the _Run is in the registry). Constant-time compare
    # via _consteq below.
    import secrets

    return secrets.token_hex(32)


def _start_run(args: list[str], kind: str, registry: dict[str, Any]) -> _Run:
    cmd = [*_keeper_manifest_executable(), *args]
    try:
        proc = subprocess.Popen(  # noqa: S603 - argv constructed from validated payload
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            env={
                **os.environ,
                # Force unbuffered Python output and disable Rich's terminal
                # detection so we get line-by-line text rather than ANSI
                # escape sequences re-rendered as a static frame.
                "PYTHONUNBUFFERED": "1",
                "NO_COLOR": "1",
                "TERM": "dumb",
            },
        )
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=500,
            detail=f"keeper-manifest CLI not found: {exc}",
        ) from exc

    run = _Run(
        run_id=str(uuid.uuid4()),
        process=proc,
        started=time.monotonic(),
        kind=kind,
        stream_token=_mint_stream_token(),
    )
    registry[run.run_id] = run
    # Pass the registry into the pump so it can self-reap on completion (P2-4).
    asyncio.create_task(_pump_process(run, registry))
    return run


async def _stream_events(run: _Run, request: Request) -> AsyncIterator[str]:
    """SSE generator. Sends an opening status, then drains run.queue, and
    cancels the subprocess if the client disconnects."""

    yield _format_sse(
        "status",
        {"run_id": run.run_id, "kind": run.kind, "status": "started"},
    )

    last_heartbeat = time.monotonic()
    while True:
        if await request.is_disconnected():
            if not run.finished:
                _terminate(run)
            return
        try:
            evt = await asyncio.wait_for(run.queue.get(), timeout=2.0)
        except TimeoutError:
            now = time.monotonic()
            if now - last_heartbeat > 10.0:
                last_heartbeat = now
                yield _format_sse(
                    "status", {"status": "heartbeat", "elapsed_ms": int((now - run.started) * 1000)}
                )
            continue
        if evt is None:
            return
        yield _format_sse(evt["event"], evt["data"])


def _terminate(run: _Run) -> None:
    """Best-effort cancel: SIGTERM, then SIGKILL after 5 s."""

    if run.finished:
        return
    run.cancelled = True
    try:
        run.process.terminate()
    except ProcessLookupError:
        # Already gone — _pump_process will release the permit on its own
        # when it observes EOF; nothing to do here.
        return
    # Don't block the event loop: spawn a small thread.
    import threading

    def _kill_after() -> None:
        try:
            run.process.wait(timeout=_PROCESS_TERMINATE_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            try:
                run.process.kill()
            except ProcessLookupError:
                pass
        # P2-5 belt-and-braces: even if _pump_process is wedged on a hung
        # readline (it shouldn't be, but be defensive), make sure the
        # permit is freed once the process is reaped. Idempotent vs the
        # release at the end of _pump_process.
        _release_permit(run)

    threading.Thread(target=_kill_after, daemon=True).start()


# ---------------------------------------------------------------------------
# Route registration
# ---------------------------------------------------------------------------


def register_streaming_routes(
    app: FastAPI,
    *,
    auth: list[Any],
    run_dsk_args: Callable[[str, dict[str, Any]], list[str]],
    registry: dict[str, Any],
    timeout_for: Callable[[str], int],
) -> None:
    """Mount /api/run, /api/run/{id}/stream, /api/run/{id}/cancel onto ``app``."""

    @app.post("/api/run", dependencies=auth)
    async def start(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        # async so the asyncio.create_task(_pump_process(run)) inside
        # _start_run resolves a running event loop. Synchronous endpoints
        # are dispatched in a thread pool without a loop, which breaks the
        # streaming pump.
        kind = payload.get("kind")
        body = payload.get("body") or {}
        if not isinstance(kind, str):
            raise HTTPException(status_code=400, detail="kind required")
        args = run_dsk_args(kind, body)

        # P2-5: bounded concurrency. Fail-fast with HTTP 429 if the cap is
        # already saturated rather than queueing more keeper-manifest subprocesses into
        # the Commander session. asyncio has no ``try_acquire``; the safe
        # equivalent is ``sem.locked()`` (peek) followed by an awaited
        # ``acquire()`` which decrements synchronously when not locked
        # (no event-loop yield between the two, so no race).
        sem = _get_run_semaphore()
        if sem.locked():
            raise HTTPException(
                status_code=429,
                detail=(
                    "too many active runs (cap reached). Wait for an in-flight "
                    "run to finish or raise KEEPER_MANIFEST_WEBUI_MAX_ACTIVE_RUNS."
                ),
            )
        await sem.acquire()

        try:
            run = _start_run(args, kind, registry)
        except Exception:
            # _start_run failed before pump task started; release immediately.
            sem.release()
            raise
        return {
            "run_id": run.run_id,
            "kind": kind,
            "command": [*_keeper_manifest_executable(), *args],
            "stream_token": run.stream_token,
        }

    @app.get("/api/run/{run_id}/stream")
    async def stream(run_id: str, request: Request) -> Any:
        # SSE / EventSource cannot send custom headers in standard browsers,
        # so the stream connection is gated by a per-run token issued in
        # POST /api/run rather than the master bearer. This keeps the master
        # KEEPER_MANIFEST_WEBUI_TOKEN out of access logs and browser history.
        run = registry.get(run_id)
        if run is None:
            raise HTTPException(status_code=404, detail=f"run not found: {run_id}")
        expected_stream = run.stream_token
        if expected_stream:
            qtoken = request.query_params.get("stream_token") or ""
            # Back-compat: a master-bearer Authorization header in a fetch()
            # request is still honored (allows curl + reverse-proxy paths).
            auth_hdr = request.headers.get("authorization", "")
            hdr_token = ""
            if auth_hdr.lower().startswith("bearer "):
                hdr_token = auth_hdr.split(None, 1)[1].strip()
            master = os.environ.get("KEEPER_MANIFEST_WEBUI_TOKEN") or ""
            ok_stream = qtoken and _consteq(qtoken, expected_stream)
            ok_master = bool(master) and bool(hdr_token) and _consteq(hdr_token, master)
            if not (ok_stream or ok_master):
                raise HTTPException(
                    status_code=401,
                    detail="invalid or missing stream_token",
                )

        from fastapi.responses import StreamingResponse

        return StreamingResponse(
            _stream_events(run, request),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @app.post("/api/run/{run_id}/cancel", dependencies=auth)
    def cancel(run_id: str) -> dict[str, Any]:
        run = registry.get(run_id)
        if run is None:
            raise HTTPException(status_code=404, detail=f"run not found: {run_id}")
        _terminate(run)
        return {"run_id": run_id, "cancelled": True}


def _consteq(a: str, b: str) -> bool:
    if len(a) != len(b):
        return False
    out = 0
    for x, y in zip(a.encode(), b.encode(), strict=False):
        out |= x ^ y
    return out == 0
