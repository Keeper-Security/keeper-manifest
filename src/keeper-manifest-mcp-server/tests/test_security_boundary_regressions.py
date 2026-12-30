"""Real FastMCP boundaries replace obsolete skipped custom JSON-RPC tests."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys

import pytest

from keeper_manifest_mcp_server.server import create_server

CANARY = "unlabelled-secret-boundary-canary"


def test_framework_validation_error_never_echoes_input():
    app = create_server()
    with pytest.raises(Exception) as caught:
        asyncio.run(app.call_tool("keeper-manifest.list_records", {"manifest_path": {"ordinary": CANARY}}))
    assert CANARY not in str(caught.value)


@pytest.mark.parametrize("kind", ["bytes", "depth"])
def test_actual_tool_boundary_limits_raw_arguments_before_execution(monkeypatch, kind):
    app = create_server()
    calls = []

    @app.tool(name="boundary", description="test")
    def boundary(value: dict | str) -> dict:
        calls.append(value)
        return {"accepted": True}

    monkeypatch.setenv("KEEPER_MANIFEST_MCP_MAX_ARGUMENT_BYTES", "64")
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_MAX_ARGUMENT_DEPTH", "3")
    value = CANARY * 20 if kind == "bytes" else {"a": {"b": {"c": CANARY}}}
    with pytest.raises(Exception) as caught:
        asyncio.run(app.call_tool("boundary", {"value": value}))
    assert CANARY not in str(caught.value)
    assert not calls


def test_actual_tool_boundary_accepts_at_byte_limit_and_preserves_schema(monkeypatch):
    app = create_server()
    calls = []

    @app.tool(name="boundary", description="test")
    def boundary(value: str) -> dict:
        calls.append(value)
        return {"accepted": True}

    arguments = {"value": "normal"}
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_MAX_ARGUMENT_BYTES", str(len(json.dumps(arguments).encode())))
    asyncio.run(app.call_tool("boundary", arguments))
    assert calls == ["normal"]
    metadata = asyncio.run(app.list_tools())
    assert next(t for t in metadata if t.name == "boundary").inputSchema["properties"]["value"]["type"] == "string"


@pytest.mark.parametrize(
    "frame",
    [
        b"{" + CANARY.encode(),
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {"x": CANARY * 100}}).encode(),
    ],
)
def test_real_stdio_rejects_invalid_or_oversized_frames_without_echo(frame):
    env = os.environ.copy()
    env["KEEPER_MANIFEST_MCP_MAX_FRAME_BYTES"] = "256"
    result = subprocess.run(
        [sys.executable, "-m", "keeper_manifest_mcp_server.server"],
        input=frame + b"\n",
        capture_output=True,
        env=env,
        timeout=10,
        check=False,
    )
    assert result.returncode != 0
    assert CANARY.encode() not in result.stdout + result.stderr
    assert b"MCP input rejected" in result.stderr


def test_mcp_inspection_and_framework_exception_redaction(tmp_path, monkeypatch):
    import yaml

    app = create_server()
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))
    path = tmp_path / "vault.yaml"
    path.write_text(
        yaml.safe_dump(
            {
                "schema": "keeper-vault.v1",
                "records": [
                    {
                        "uid_ref": "one",
                        "type": "login",
                        "title": "One",
                        "fields": [{"type": "password", "value": [CANARY]}],
                    }
                ],
            }
        )
    )
    result = asyncio.run(
        app.call_tool("keeper-manifest.inspect_record", {"manifest_path": str(path), "record_uid": "one"})
    )
    assert CANARY not in str(result)

    @app.tool(name="boom", description="test")
    def boom() -> str:
        raise RuntimeError(CANARY)

    with pytest.raises(Exception) as caught:
        asyncio.run(app.call_tool("boom", {}))
    assert CANARY not in str(caught.value)


@pytest.mark.parametrize("delta", [-1, 0, 1])
def test_bounded_stdio_reader_exact_byte_boundary(monkeypatch, delta):
    import io
    from types import SimpleNamespace

    from keeper_manifest_mcp_server.server import _BoundedStdin

    size = 128 + delta
    base = json.dumps({"jsonrpc": "2.0", "method": "ping", "id": 1, "params": {"x": ""}}, separators=(",", ":"))
    raw = base.replace('"x":""', '"x":"' + "a" * (size - len(base)) + '"').encode()
    reads = []

    class Input(io.BytesIO):
        def readline(self, size=-1):
            reads.append(size)
            return super().readline(size)

    monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=Input(raw + b"\n")))
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_MAX_FRAME_BYTES", "128")
    if delta > 0:
        with pytest.raises(RuntimeError, match="MCP input rejected"):
            asyncio.run(_BoundedStdin().__anext__())
    else:
        assert asyncio.run(_BoundedStdin().__anext__()).strip().encode() == raw
    assert reads == [130]


def test_bounded_stdio_reader_accepts_crlf_at_exact_byte_boundary(monkeypatch):
    import io
    from types import SimpleNamespace

    from keeper_manifest_mcp_server.server import _BoundedStdin

    base = json.dumps({"jsonrpc": "2.0", "method": "ping", "id": 1, "params": {"x": ""}}, separators=(",", ":"))
    raw = base.replace('"x":""', '"x":"' + "a" * (128 - len(base)) + '"').encode()
    assert len(raw) == 128

    monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(raw + b"\r\n")))
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_MAX_FRAME_BYTES", "128")
    assert asyncio.run(_BoundedStdin().__anext__()).strip().encode() == raw


def test_b2_09_refusal_explain_and_policy_check_run_canonical_refusal_predicates_and_validate_inputs(
    tmp_path,
    monkeypatch,
) -> None:
    """B2-09: refusal_explain / policy_check reject control-char paths and run RefusalRunner(DEFAULT_PREDICATES)."""
    import yaml

    from keeper_manifest_mcp_server.tools.refusal_explain import policy_check, refusal_explain

    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))

    bad_input = refusal_explain(manifest_path="bad\npath.yaml")
    assert "error" in bad_input
    assert bad_input.get("redacted") is True

    violating = tmp_path / "violating.yaml"
    violating.write_text(
        yaml.safe_dump(
            {
                "schema": "pam-environment.v1",
                "name": "violating-pam",
                "resources": [
                    {
                        "uid_ref": "res.bad",
                        "name": "Bad Resource",
                        "otp": "*",
                        "notes": "password leaked in incident",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    explained = refusal_explain(manifest_path=str(violating))
    predicates = {v.get("predicate") for v in explained["refusals"]}
    assert "refuse_wildcard_scope" in predicates
    assert "refuse_pre_compromised" in predicates

    checked = policy_check(manifest_path=str(violating))
    assert checked["status"] == "refused"
    assert len(checked["refusals"]) >= 2


# ── KM-24 Stage 1 RED: async call_tool concurrency cap & child cancellation ──


def _setup_fake_cli_workspace(tmp_path, monkeypatch, cli_body: str):
    """Install a bytecode-free synthetic `keeper_manifest.cli` module on PYTHONPATH."""
    pkg_root = tmp_path / "fake_cli_site"
    km_dir = pkg_root / "keeper_manifest"
    km_dir.mkdir(parents=True, exist_ok=True)
    (km_dir / "__init__.py").write_text("", encoding="utf-8")
    (km_dir / "cli.py").write_text(cli_body, encoding="utf-8")

    ws_dir = tmp_path / "workspace"
    ws_dir.mkdir(exist_ok=True)
    existing_pp = os.environ.get("PYTHONPATH", "")
    new_pp = f"{pkg_root}{os.pathsep}{existing_pp}" if existing_pp else str(pkg_root)
    monkeypatch.setenv("PYTHONPATH", new_pp)
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(ws_dir))
    # Production intentionally blocks PYTHONPATH in child CLI envs; opt in for
    # this test fixture's synthetic `keeper_manifest.cli` module only.
    from keeper_manifest_mcp_server import providers_gate

    monkeypatch.setattr(
        providers_gate,
        "_SAFE_SUBPROCESS_ENV_EXACT",
        providers_gate._SAFE_SUBPROCESS_ENV_EXACT | {"PYTHONPATH"},
    )
    return ws_dir


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        import ctypes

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


def _reap_stray_pids(pids: list[int]) -> None:
    import signal
    import time

    self_pid = os.getpid()
    safe_pids = [pid for pid in set(pids) if pid > 1 and pid != self_pid]
    if os.name == "nt":
        import ctypes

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
            except OSError:
                pass
    deadline = time.monotonic() + 0.4
    for pid in safe_pids:
        while _pid_alive(pid) and time.monotonic() < deadline:
            if hasattr(os, "WNOHANG"):
                try:
                    os.waitpid(pid, os.WNOHANG)
                except (ChildProcessError, OSError):
                    pass
            time.sleep(0.02)


def test_km24_concurrent_call_tool_enforces_max_concurrent_children(tmp_path, monkeypatch) -> None:
    state_dir = tmp_path / "conc_state"
    state_dir.mkdir()
    ws_dir = _setup_fake_cli_workspace(
        tmp_path,
        monkeypatch,
        (
            "import os, pathlib, time\n"
            f"state = pathlib.Path({str(state_dir)!r})\n"
            "live = state / f'live-{os.getpid()}'\n"
            "live.write_text('1')\n"
            "log = state / f'peak-{os.getpid()}'\n"
            "deadline = time.monotonic() + 0.28\n"
            "peak = 1\n"
            "while time.monotonic() < deadline:\n"
            "    cur = len(list(state.glob('live-*')))\n"
            "    if cur > peak:\n"
            "        peak = cur\n"
            "    time.sleep(0.02)\n"
            "live.unlink(missing_ok=True)\n"
            "log.write_text(str(peak))\n"
            "print('validated')\n"
        ),
    )
    manifests = []
    for idx in range(3):
        mf = ws_dir / f"m{idx}.yaml"
        mf.write_text("schema: keeper-vault.v1\nrecords: []\n", encoding="utf-8")
        manifests.append(mf)

    monkeypatch.setenv("KEEPER_MANIFEST_MCP_MAX_CONCURRENT_SUBPROCESSES", "2")
    server = create_server()

    async def _run_three() -> None:
        await asyncio.gather(
            *(server.call_tool("keeper-manifest.validate_manifest", {"manifest_path": str(mf)}) for mf in manifests)
        )

    asyncio.run(_run_three())
    peaks = [int(p.read_text().strip()) for p in state_dir.glob("peak-*")]
    assert len(peaks) == 3
    assert max(peaks) == 2, (
        f"expected non-blocking concurrency capped at exactly 2 simultaneous children, got {max(peaks)}"
    )


def test_km24_cancelling_queued_waiter_spawns_zero_children(tmp_path, monkeypatch) -> None:
    spawn_dir = tmp_path / "queued_spawns"
    spawn_dir.mkdir()
    ws_dir = _setup_fake_cli_workspace(
        tmp_path,
        monkeypatch,
        (
            "import os, pathlib, time\n"
            f"d = pathlib.Path({str(spawn_dir)!r})\n"
            "(d / f'pid-{os.getpid()}').write_text('1')\n"
            "time.sleep(0.45)\n"
            "print('ok')\n"
        ),
    )
    mf1 = ws_dir / "first.yaml"
    mf2 = ws_dir / "queued.yaml"
    mf1.write_text("schema: keeper-vault.v1\nrecords: []\n", encoding="utf-8")
    mf2.write_text("schema: keeper-vault.v1\nrecords: []\n", encoding="utf-8")

    monkeypatch.setenv("KEEPER_MANIFEST_MCP_MAX_CONCURRENT_SUBPROCESSES", "1")
    server = create_server()

    async def _exercise() -> None:
        first = asyncio.create_task(server.call_tool("keeper-manifest.validate_manifest", {"manifest_path": str(mf1)}))
        # Wait briefly for the first child to claim the single subprocess slot.
        for _ in range(30):
            if list(spawn_dir.glob("pid-*")):
                break
            await asyncio.sleep(0.02)

        queued = asyncio.create_task(server.call_tool("keeper-manifest.validate_manifest", {"manifest_path": str(mf2)}))
        await asyncio.sleep(0.06)
        queued.cancel()
        with pytest.raises(asyncio.CancelledError):
            await queued
        await first

    try:
        asyncio.run(_exercise())
        spawned_pids = [int(p.name.split("-")[1]) for p in spawn_dir.glob("pid-*")]
        assert len(spawned_pids) == 1, (
            f"queued waiter cancellation must spawn 0 extra children; saw {len(spawned_pids)}"
        )
    finally:
        _reap_stray_pids([int(p.name.split("-")[1]) for p in spawn_dir.glob("pid-*")])


@pytest.mark.parametrize("use_stub", [False, True])
def test_km24_cancelling_active_call_tool_reaps_child_and_frees_slot(
    tmp_path,
    monkeypatch,
    use_stub: bool,
) -> None:
    import time

    import keeper_manifest_mcp_server.server as server_mod

    pid_dir = tmp_path / "cancel_pids"
    pid_dir.mkdir()
    ws_dir = _setup_fake_cli_workspace(
        tmp_path,
        monkeypatch,
        (
            "import os, pathlib, sys, time\n"
            f"d = pathlib.Path({str(pid_dir)!r})\n"
            "target = sys.argv[-1]\n"
            "if target.endswith('slow.yaml'):\n"
            "    (d / 'slow.pid').write_text(str(os.getpid()))\n"
            "    time.sleep(1.4)\n"
            "print('ok')\n"
        ),
    )
    slow_mf = ws_dir / "slow.yaml"
    fast_mf = ws_dir / "fast.yaml"
    slow_mf.write_text("schema: keeper-vault.v1\nrecords: []\n", encoding="utf-8")
    fast_mf.write_text("schema: keeper-vault.v1\nrecords: []\n", encoding="utf-8")

    monkeypatch.setenv("KEEPER_MANIFEST_MCP_MAX_CONCURRENT_SUBPROCESSES", "1")
    if use_stub:
        monkeypatch.setattr(server_mod, "FastMCP", None)
    server = server_mod.create_server()

    slow_pid = -1

    async def _run_and_cancel() -> tuple[float, bool, object]:
        nonlocal slow_pid
        started = time.monotonic()
        task = asyncio.create_task(
            server.call_tool("keeper-manifest.validate_manifest", {"manifest_path": str(slow_mf)})
        )
        pid_path = pid_dir / "slow.pid"
        for _ in range(30):
            if pid_path.exists():
                raw_pid = pid_path.read_text().strip()
                if raw_pid.isdigit():
                    slow_pid = int(raw_pid)
                    break
            await asyncio.sleep(0.02)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        cancel_elapsed = time.monotonic() - started
        if slow_pid <= 0 and pid_path.exists():
            raw_pid = pid_path.read_text().strip()
            if raw_pid.isdigit():
                slow_pid = int(raw_pid)
        alive_right_after_cancel = _pid_alive(slow_pid) if slow_pid > 0 else True
        followup = await server.call_tool("keeper-manifest.validate_manifest", {"manifest_path": str(fast_mf)})
        return cancel_elapsed, alive_right_after_cancel, followup

    try:
        elapsed, alive_after_cancel, followup = asyncio.run(_run_and_cancel())
        assert slow_pid > 0, "slow child should have started before cancellation"
        assert elapsed < 0.9, f"active cancellation blocked for {elapsed:.2f}s instead of terminating child"
        assert not alive_after_cancel, "owned child must be terminated and reaped before CancelledError finishes"
        assert "ok" in str(followup)
    finally:
        if (pid_dir / "slow.pid").exists() and slow_pid <= 0:
            slow_pid = int((pid_dir / "slow.pid").read_text().strip() or "-1")
        _reap_stray_pids([slow_pid])


def test_km24_lightweight_list_families_completes_while_subprocess_tool_runs(
    tmp_path,
    monkeypatch,
) -> None:
    import time

    ws_dir = _setup_fake_cli_workspace(
        tmp_path,
        monkeypatch,
        "import time\ntime.sleep(0.65)\nprint('done')\n",
    )
    slow_mf = ws_dir / "slow.yaml"
    slow_mf.write_text("schema: keeper-vault.v1\nrecords: []\n", encoding="utf-8")
    server = create_server()

    async def _race() -> float:
        slow_task = asyncio.create_task(
            server.call_tool("keeper-manifest.validate_manifest", {"manifest_path": str(slow_mf)})
        )
        await asyncio.sleep(0.04)
        hb_started = time.monotonic()
        hb_res = await server.call_tool("keeper-manifest.list_families", {})
        hb_elapsed = time.monotonic() - hb_started
        assert "keeper-vault.v1" in str(hb_res) and "pam-environment.v1" in str(hb_res)
        await slow_task
        return hb_elapsed

    heartbeat_seconds = asyncio.run(_race())
    assert heartbeat_seconds < 0.3, (
        f"list_families took {heartbeat_seconds:.2f}s; sync subprocess tool blocked event loop"
    )


def test_km24_output_quota_rejection_through_call_tool_redacts_canary(
    tmp_path,
    monkeypatch,
) -> None:
    import time

    ws_dir = _setup_fake_cli_workspace(
        tmp_path,
        monkeypatch,
        (
            "import sys, time\n"
            f"sys.stdout.write('password={CANARY}:' + ('x' * 4096))\n"
            "sys.stdout.flush()\n"
            "time.sleep(1.3)\n"
        ),
    )
    mf = ws_dir / "flood.yaml"
    mf.write_text("schema: keeper-vault.v1\nrecords: []\n", encoding="utf-8")
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_MAX_OUTPUT_BYTES", "2048")
    server = create_server()

    started = time.monotonic()
    outcome_text = ""
    try:
        res = asyncio.run(server.call_tool("keeper-manifest.validate_manifest", {"manifest_path": str(mf)}))
        outcome_text = str(res)
        assert "'valid': False" in outcome_text or '"valid": false' in outcome_text.lower()
    except Exception as exc:  # noqa: BLE001
        outcome_text = str(exc)
    elapsed = time.monotonic() - started

    assert elapsed < 0.9, f"quota flood was not killed while running (elapsed={elapsed:.2f}s)"
    assert CANARY not in outcome_text


# ── KM-28 + S3C-CT-01 Stage 1 RED: MCP policy_check 4-state, provenance & boundary ──

from pathlib import Path  # noqa: E402


def _unwrap_mcp_call_result(raw: object) -> dict[str, object]:
    """Normalize FastMCP (content_list, structured_dict) / list[TextContent] / dict return."""
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, tuple) and len(raw) == 2:
        content, structured = raw
        if isinstance(structured, dict):
            inner = structured.get("result")
            if isinstance(inner, dict):
                return inner
            if "status" in structured or "decision" in structured or "pack" in structured:
                return structured
        raw = content
    if isinstance(raw, (list, tuple)) and raw:
        first = raw[0]
        text = getattr(first, "text", None)
        if isinstance(text, str):
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                return parsed
    raise AssertionError(f"unexpected MCP call_tool return shape: {type(raw)!r} -> {raw!r}")


def test_km28_mcp_policy_check_signature_isolation_and_unconfigured_four_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import inspect

    import yaml

    from keeper_manifest_mcp_server.safety import APPLY_BLOCKED
    from keeper_manifest_mcp_server.tools.refusal_explain import policy_check

    sig = inspect.signature(policy_check)
    assert list(sig.parameters.keys()) == ["manifest_path"]
    assert sig.parameters["manifest_path"].default is inspect.Parameter.empty
    assert APPLY_BLOCKED is True
    assert not [m for m in sys.modules if m == "keepercommander" or m.startswith("keepercommander.")]

    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))
    monkeypatch.delenv("KEEPER_MANIFEST_POLICY_PATH", raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_POLICY_ENGINE", raising=False)

    clean_mf = tmp_path / "clean.yaml"
    clean_mf.write_text(
        yaml.safe_dump({"schema": "pam-environment.v1", "name": "clean-pam", "resources": []}),
        encoding="utf-8",
    )

    server = create_server()
    via_call_tool = _unwrap_mcp_call_result(
        asyncio.run(server.call_tool("keeper-manifest.policy_check", {"manifest_path": str(clean_mf)}))
    )
    direct = policy_check(manifest_path=str(clean_mf))

    for payload in (via_call_tool, direct):
        assert payload["mutation"] is False
        assert payload.get("pack") == "baseline-2026"
        assert payload.get("refusals") == []
        assert payload.get("status") == "ok"
        assert payload.get("decision") == "allowed"
        assert payload.get("violations") == []
        ext = payload.get("external_policy")
        assert isinstance(ext, dict)
        assert ext.get("configured") is False
        assert ext.get("evaluated") is False
        assert ext.get("decision") == "unavailable"
        assert isinstance(payload.get("provenance"), dict)

    violating_mf = tmp_path / "violating.yaml"
    violating_mf.write_text(
        yaml.safe_dump(
            {
                "schema": "pam-environment.v1",
                "name": "bad-pam",
                "resources": [{"uid_ref": "res.wild", "name": "Wild", "otp": "*"}],
            }
        ),
        encoding="utf-8",
    )
    refused_payload = _unwrap_mcp_call_result(
        asyncio.run(server.call_tool("keeper-manifest.policy_check", {"manifest_path": str(violating_mf)}))
    )
    assert refused_payload["mutation"] is False
    assert refused_payload.get("pack") == "baseline-2026"
    assert len(refused_payload.get("refusals") or []) >= 1  # type: ignore[arg-type]
    assert refused_payload.get("status") == "refused"
    assert refused_payload.get("decision") == "refused"
    assert len(refused_payload.get("violations") or []) >= 1  # type: ignore[arg-type]
    ext_ref = refused_payload.get("external_policy")
    assert isinstance(ext_ref, dict)
    assert ext_ref.get("evaluated") is False
    assert not [m for m in sys.modules if m == "keepercommander" or m.startswith("keepercommander.")]


def test_km28_mcp_policy_check_configured_external_states_and_canary_scrubbing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import hashlib
    from unittest.mock import MagicMock

    import yaml

    from keeper_manifest_mcp_server.safety import APPLY_BLOCKED

    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))
    rego = tmp_path / "gate.rego"
    rego_bytes = b"package keeper.pam\n"
    rego.write_bytes(rego_bytes)
    expected_rego_sha = hashlib.sha256(rego_bytes).hexdigest()
    monkeypatch.setenv("KEEPER_MANIFEST_POLICY_PATH", str(rego))
    monkeypatch.delenv("KEEPER_MANIFEST_POLICY_ENGINE", raising=False)

    mf = tmp_path / "manifest.yaml"
    mf.write_text(
        yaml.safe_dump(
            {
                "schema": "keeper-vault.v1",
                "records": [
                    {
                        "uid_ref": "rec.secret",
                        "type": "login",
                        "title": "Secret",
                        "fields": [{"type": "password", "value": [CANARY]}],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    server = create_server()

    # 1. Configured missing OPA binary -> unavailable (never falsely allowed/ok)
    def missing_opa(*_args: object, **_kwargs: object) -> object:
        raise FileNotFoundError("opa not installed")

    monkeypatch.setattr("keeper_manifest.policy.engine.subprocess.run", missing_opa)
    unavail = _unwrap_mcp_call_result(
        asyncio.run(server.call_tool("keeper-manifest.policy_check", {"manifest_path": str(mf)}))
    )
    assert unavail["mutation"] is False
    assert "pack" in unavail and "refusals" in unavail
    assert unavail.get("decision") == "unavailable"
    assert unavail.get("status") == "unavailable"
    ext_unavail = unavail.get("external_policy")
    assert isinstance(ext_unavail, dict)
    assert ext_unavail.get("configured") is True
    assert ext_unavail.get("evaluated") is False
    assert ext_unavail.get("decision") == "unavailable"
    assert CANARY not in json.dumps(unavail)

    opa_caps = MagicMock(returncode=0, stderr="", stdout='{"builtins": []}')

    def _stub_opa(eval_result: object) -> object:
        def _run(cmd: object, *_a: object, **_k: object) -> object:
            if isinstance(cmd, list) and cmd[:2] == ["opa", "capabilities"]:
                return opa_caps
            return eval_result

        return _run

    # 2. Configured OPA deny with secret canary -> refused + provenance + scrubbed
    deny_canary = "km28-mcp-deny-canary-55"
    opa_deny = MagicMock(
        returncode=0,
        stderr="",
        stdout=json.dumps({"result": [{"expressions": [{"value": [f"policy blocked password={deny_canary}"]}]}]}),
    )
    monkeypatch.setattr(
        "keeper_manifest.policy.engine._resolve_policy_executable",
        lambda name: name,
    )
    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.exec.resolve_safe_keeper_executable",
        lambda name, **_k: name,
    )
    monkeypatch.setattr("keeper_manifest.policy.engine.subprocess.run", _stub_opa(opa_deny))
    refused = _unwrap_mcp_call_result(
        asyncio.run(server.call_tool("keeper-manifest.policy_check", {"manifest_path": str(mf)}))
    )
    refused_blob = json.dumps(refused)
    assert refused["mutation"] is False
    assert refused.get("decision") == "refused"
    assert refused.get("status") == "refused"
    ext_refused = refused.get("external_policy")
    assert isinstance(ext_refused, dict)
    assert ext_refused.get("configured") is True
    assert ext_refused.get("evaluated") is True
    assert ext_refused.get("decision") == "refused"
    assert isinstance(refused.get("provenance"), dict)
    assert expected_rego_sha in refused_blob
    assert deny_canary not in refused_blob
    assert CANARY not in refused_blob

    # 3. Configured OPA malformed/nonzero output with canary -> error + evaluated=False + scrubbed
    err_canary = "km28-mcp-err-canary-66"
    opa_err = MagicMock(
        returncode=2,
        stderr=f"opa crash api_token={err_canary}",
        stdout="",
    )
    monkeypatch.setattr("keeper_manifest.policy.engine.subprocess.run", _stub_opa(opa_err))
    errored = _unwrap_mcp_call_result(
        asyncio.run(server.call_tool("keeper-manifest.policy_check", {"manifest_path": str(mf)}))
    )
    errored_blob = json.dumps(errored)
    assert errored["mutation"] is False
    assert errored.get("decision") == "error"
    assert errored.get("status") == "error"
    ext_err = errored.get("external_policy")
    assert isinstance(ext_err, dict)
    assert ext_err.get("evaluated") is False
    assert ext_err.get("decision") == "error"
    assert err_canary not in errored_blob
    assert CANARY not in errored_blob
    assert APPLY_BLOCKED is True
    assert not [m for m in sys.modules if m == "keepercommander" or m.startswith("keepercommander.")]


def test_s3c_ct03_mcp_propose_cyberark_import_isolates_providers_and_sdk(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import importlib.abc
    from collections.abc import Sequence
    from importlib.machinery import ModuleSpec

    forbidden_prefixes = ("keepercommander", "keeper_manifest.providers")

    class _ProviderAndSdkBlocker(importlib.abc.MetaPathFinder):
        def find_spec(
            self,
            fullname: str,
            path: Sequence[str] | None,
            target: object | None = None,
        ) -> ModuleSpec | None:
            for prefix in forbidden_prefixes:
                if fullname == prefix or fullname.startswith(prefix + "."):
                    raise ImportError(f"forbidden MCP import: {fullname}")
            return None

    for mod_name in list(sys.modules):
        if (
            mod_name == "keeper_manifest.migrate.from_cyberark"
            or mod_name == "keeper_manifest_mcp_server.tools.plan_propose"
            or any(mod_name == prefix or mod_name.startswith(prefix + ".") for prefix in forbidden_prefixes)
        ):
            monkeypatch.delitem(sys.modules, mod_name, raising=False)

    blocker = _ProviderAndSdkBlocker()
    monkeypatch.setattr(sys, "meta_path", [blocker, *sys.meta_path])

    import socket

    from keeper_manifest.migrate.from_cyberark import build_cyberark_import_kwargs

    from keeper_manifest_mcp_server.tools.plan_propose import propose_cyberark_import

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))],
    )
    built_kwargs = build_cyberark_import_kwargs(server="https://cyberark.example.com", dry_run=True)
    assert built_kwargs["server"] == "cyberark.example.com"
    assert built_kwargs["dry_run"] is True

    direct_resp = propose_cyberark_import("https://cyberark.example.com")
    assert direct_resp.get("applied") is False
    assert direct_resp.get("mock_provider_only") is True
    plan_payload = direct_resp.get("plan_object")
    assert isinstance(plan_payload, dict)
    kwargs_payload = plan_payload.get("kwargs")
    assert isinstance(kwargs_payload, dict)
    assert kwargs_payload.get("server") == "cyberark.example.com"
    assert kwargs_payload.get("dry_run") is True

    server = create_server()
    via_mcp = _unwrap_mcp_call_result(
        asyncio.run(
            server.call_tool(
                "keeper-manifest.propose_cyberark_import",
                {"pvwa_host": "https://cyberark.example.com"},
            )
        )
    )
    assert via_mcp.get("applied") is False
    mcp_plan = via_mcp.get("plan_object")
    assert isinstance(mcp_plan, dict)
    mcp_kwargs = mcp_plan.get("kwargs")
    assert isinstance(mcp_kwargs, dict)
    assert mcp_kwargs.get("server") == "cyberark.example.com"

    assert "keeper_manifest.providers" not in sys.modules
    assert not [m for m in sys.modules if m.startswith("keeper_manifest.providers.")]
    assert "keepercommander" not in sys.modules
    assert not [m for m in sys.modules if m.startswith("keepercommander.")]


def test_mcp_security_sweep_env_allowlist_scope_and_bounded_extract(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """#6 Medium: live-mode env allowlist, reject non-null list_principals scope, bounded read."""
    from keeper_manifest_mcp_server.providers_gate import _sanitized_subprocess_env
    from keeper_manifest_mcp_server.redact import extract_manifest_secrets
    from keeper_manifest_mcp_server.tools.manifest_inspect import list_principals

    monkeypatch.setenv("KEEPER_MANIFEST_MCP_ALLOW_LIVE_PROVIDERS", "1")
    monkeypatch.setenv("KEEPER_EMAIL", "svc@example.com")
    monkeypatch.setenv("KSM_CONFIG_BASE64", "abc")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws-secret")  # pragma: allowlist secret
    monkeypatch.setenv("GITHUB_TOKEN", "ghp-secret")  # pragma: allowlist secret
    monkeypatch.setenv("PYTHONPATH", "/tmp/evil")
    monkeypatch.setenv("PYTHONSTARTUP", "/tmp/evil.py")
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_ARBITRARY", "leak")

    live_env = _sanitized_subprocess_env()
    assert live_env.get("KEEPER_EMAIL") == "svc@example.com"
    assert live_env.get("KSM_CONFIG_BASE64") == "abc"
    for blocked in (
        "AWS_SECRET_ACCESS_KEY",
        "GITHUB_TOKEN",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "KEEPER_MANIFEST_MCP_ARBITRARY",
    ):
        assert blocked not in live_env

    # list_principals rejects non-null scope rather than silently discarding it.
    resp = list_principals(scope="prod")
    assert "error" in resp and "scope" in resp["error"]

    # extract_manifest_secrets rejects oversized files via read_text_limited.
    big = tmp_path / "big.yaml"
    big.write_bytes(b"a: " + b"x" * (4 * 1024 * 1024 + 16))
    assert extract_manifest_secrets(big) == ()
