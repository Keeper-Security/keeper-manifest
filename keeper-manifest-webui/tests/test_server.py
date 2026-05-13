"""Smoke tests for the Keeper Manifest web UI backend.

These tests exercise the FastAPI factory without binding to a port. They
deliberately avoid asserting on the *content* of keeper-manifest output (which evolves)
and instead pin:

- the structural contract of the ``CommandResult`` envelope, and
- the path-traversal guard on manifest endpoints, and
- the ack-gate on apply / import,
- the loopback-bind refusal in ``run()``,
- the bearer-token gate when ``KEEPER_MANIFEST_WEBUI_TOKEN`` is set,
- the kill-switch on the silent-provider-rewrite that the previous version
  applied to the report endpoint,
- the manifest write endpoint's atomicity + traversal guard.

They skip silently when fastapi/httpx are not installed, so the dev/test
matrix is not forced to install the ``webui`` extra.
"""

from __future__ import annotations

from pathlib import Path

import pytest

fastapi = pytest.importorskip("fastapi")
testclient = pytest.importorskip("fastapi.testclient")

from fastapi.testclient import TestClient  # noqa: E402

from keeper_manifest_webui import server as srv  # noqa: E402
from keeper_manifest_webui import stream as stream_mod  # noqa: E402


@pytest.fixture(autouse=True)
def _reset_run_semaphore() -> None:
    """Ensure each test gets a fresh asyncio.Semaphore.

    The semaphore is process-global, so leftover state from a previous test
    (especially permits never released because the prior loop tore down
    before _pump_process completed) leaks into subsequent tests. Resetting
    before AND after keeps tests isolated regardless of order."""
    stream_mod._reset_run_semaphore_for_tests()
    yield
    stream_mod._reset_run_semaphore_for_tests()


@pytest.fixture
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_WORKSPACE", str(tmp_path))
    monkeypatch.delenv("KEEPER_MANIFEST_WEBUI_TOKEN", raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_WEBUI_CORS_ORIGINS", raising=False)
    (tmp_path / "examples").mkdir()
    (tmp_path / "examples" / "fake.yaml").write_text("apiVersion: pam-environment.v1\n")
    return tmp_path


@pytest.fixture
def client(workspace: Path) -> TestClient:
    # base_url="http://localhost" so the Host header in requests is "localhost"
    # (Starlette TestClient default is "testserver", which the v0.2.1
    # DNS-rebinding guard correctly rejects with 421). Tests that exercise
    # the Host-header guard explicitly override the host header per-call.
    return TestClient(srv.create_app(), base_url="http://localhost")


def test_health_returns_workspace(client: TestClient, workspace: Path) -> None:
    res = client.get("/api/health")
    assert res.status_code == 200
    payload = res.json()
    assert payload["ok"] is True
    assert payload["workspace"] == str(workspace)
    assert isinstance(payload["keeper_manifest_cmd"], list) and payload["keeper_manifest_cmd"]
    assert payload["auth_required"] is False
    assert payload["version"]


def test_index_html_served(client: TestClient) -> None:
    res = client.get("/")
    assert res.status_code == 200
    assert "keeper-manifest" in res.text
    assert "data-theme" in res.text
    assert "themeToggle" in res.text


def test_manifests_lists_yaml_under_root(client: TestClient) -> None:
    res = client.get("/api/manifests?root=examples")
    assert res.status_code == 200
    files = res.json()["files"]
    assert any(f["path"] == "examples/fake.yaml" for f in files)
    assert files[0]["family"] == ""


def test_manifest_read_traversal_rejected(client: TestClient) -> None:
    res = client.get("/api/manifest", params={"path": "../etc/passwd"})
    assert res.status_code == 400


def test_manifest_read_returns_content(client: TestClient) -> None:
    res = client.get("/api/manifest", params={"path": "examples/fake.yaml"})
    assert res.status_code == 200
    body = res.json()
    assert body["path"] == "examples/fake.yaml"
    assert "pam-environment.v1" in body["content"]


def test_manifest_read_rejects_oversized_file(client: TestClient, workspace: Path) -> None:
    large = workspace / "examples" / "large.yaml"
    large.write_text("x" * (1_048_576 + 1), encoding="utf-8")

    res = client.get("/api/manifest", params={"path": "examples/large.yaml"})

    assert res.status_code == 413


def test_manifest_write_refused_in_no_auth_default(
    client: TestClient, workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P1-3: PUT /api/manifest must refuse in the default loopback-no-auth
    posture so an attacker page on localhost cannot silently mutate manifests
    (the frontend has no save-to-disk affordance yet)."""

    monkeypatch.delenv("KEEPER_MANIFEST_WEBUI_TOKEN", raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_WEBUI_ENABLE_WRITES", raising=False)
    res = client.put(
        "/api/manifest",
        json={"path": "examples/new.yaml", "content": "apiVersion: pam-environment.v1\n"},
    )
    assert res.status_code == 403
    assert "KEEPER_MANIFEST_WEBUI_TOKEN" in res.json()["detail"]
    assert not (workspace / "examples" / "new.yaml").exists()


def test_manifest_write_round_trip_with_writes_enabled(
    client: TestClient, workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_ENABLE_WRITES", "1")
    res = client.put(
        "/api/manifest",
        json={"path": "examples/new.yaml", "content": "apiVersion: pam-environment.v1\n"},
    )
    assert res.status_code == 200
    written = (workspace / "examples" / "new.yaml").read_text()
    assert "pam-environment.v1" in written


def test_manifest_write_traversal_rejected(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_ENABLE_WRITES", "1")
    res = client.put(
        "/api/manifest",
        json={"path": "../etc/evil.yaml", "content": "x"},
    )
    assert res.status_code == 400


def test_manifest_write_extension_enforced(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_ENABLE_WRITES", "1")
    res = client.put(
        "/api/manifest",
        json={"path": "examples/bad.txt", "content": "x"},
    )
    assert res.status_code == 400


def test_doctor_returns_structured_rows(client: TestClient) -> None:
    res = client.get("/api/doctor")
    assert res.status_code == 200
    body = res.json()
    assert "rows" in body and isinstance(body["rows"], list)
    checks = {row["check"] for row in body["rows"]}
    assert "Python" in checks
    assert "keepercommander" in checks


def test_apply_without_ack_forces_dry_run(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: dict[str, list[str]] = {}

    def fake_run(args, *, parse_json=False, cwd=None, timeout=120):  # noqa: ANN001, ARG001
        captured["args"] = list(args)
        return srv.CommandResult(
            command=["keeper-manifest", *args],
            exit_code=0,
            stdout="",
            stderr="",
            data=None,
            duration_ms=1,
        )

    monkeypatch.setattr(srv, "_run_keeper_manifest", fake_run)

    res = client.post(
        "/api/apply",
        json={
            "manifest": "examples/fake.yaml",
            "provider": "mock",
            "dry_run": False,
            "ack": "wrong",
        },
    )
    assert res.status_code == 200
    assert "--auto-approve" not in captured["args"]
    assert "--dry-run" in captured["args"]


def test_apply_with_ack_passes_auto_approve(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: dict[str, list[str]] = {}

    def fake_run(args, *, parse_json=False, cwd=None, timeout=120):  # noqa: ANN001, ARG001
        captured["args"] = list(args)
        return srv.CommandResult(
            command=["keeper-manifest", *args],
            exit_code=0,
            stdout="",
            stderr="",
            data=None,
            duration_ms=1,
        )

    monkeypatch.setattr(srv, "_run_keeper_manifest", fake_run)

    res = client.post(
        "/api/apply",
        json={
            "manifest": "examples/fake.yaml",
            "provider": "mock",
            "dry_run": False,
            "ack": "I understand",
        },
    )
    assert res.status_code == 200
    assert "--auto-approve" in captured["args"]
    assert "--dry-run" not in captured["args"]


def test_report_refuses_non_commander_provider(client: TestClient) -> None:
    """Previously the server silently rewrote provider=mock -> commander.

    That was a foot-gun: operators picked mock and got "capability error" with
    no clue why. The new behaviour is an explicit 400 with the actual reason."""

    res = client.post(
        "/api/report",
        json={"kind": "password-report", "provider": "mock"},
    )
    assert res.status_code == 400
    assert "commander" in res.json()["detail"]


def test_token_gate_blocks_unauth_requests(
    workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_TOKEN", "supersecret")
    # base_url="http://localhost" so requests pass the v0.2.1 host-header
    # guard (Starlette TestClient default "testserver" is correctly rejected).
    client = TestClient(srv.create_app(), base_url="http://localhost")

    # /api/health is public on purpose so the login screen can render.
    assert client.get("/api/health").status_code == 200
    health = client.get("/api/health").json()
    assert health["auth_required"] is True

    # Authenticated endpoints reject without the bearer token.
    res = client.get("/api/orient")
    assert res.status_code == 401

    # ...and accept with the right token.
    res = client.get(
        "/api/orient",
        headers={"Authorization": "Bearer supersecret"},
    )
    assert res.status_code == 200

    # ...and reject the wrong token.
    res = client.get(
        "/api/orient",
        headers={"Authorization": "Bearer wrong"},
    )
    assert res.status_code == 401


def test_run_refuses_non_loopback_without_insecure_bind() -> None:
    with pytest.raises(SystemExit) as exc:
        srv.run(host="0.0.0.0")
    assert "non-loopback" in str(exc.value)


def test_run_requires_token_for_non_loopback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("KEEPER_MANIFEST_WEBUI_TOKEN", raising=False)
    with pytest.raises(SystemExit) as exc:
        srv.run(host="0.0.0.0", insecure_bind=True)
    assert "token" in str(exc.value).lower()


def test_plan_cache_returns_cached_on_second_call(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """First plan call populates the cache; the second call within the TTL
    must come back marked cached without invoking _run_dsk again."""

    calls: dict[str, int] = {"n": 0}

    def fake_run(args, *, parse_json=False, cwd=None, timeout=120):  # noqa: ANN001, ARG001
        calls["n"] += 1
        return srv.CommandResult(
            command=["keeper-manifest", *args],
            exit_code=0,
            stdout='{"summary": {"create": 0, "update": 0, "delete": 0, "conflict": 0, "noop": 1}}',
            stderr="",
            data={"summary": {"create": 0, "update": 0, "delete": 0, "conflict": 0, "noop": 1}},
            duration_ms=42,
        )

    monkeypatch.setattr(srv, "_run_keeper_manifest", fake_run)
    srv._plan_cache.clear()

    body = {"manifest": "examples/fake.yaml", "provider": "mock"}
    a = client.post("/api/plan", json=body).json()
    assert a["cached"] is False
    b = client.post("/api/plan", json=body).json()
    assert b["cached"] is True
    assert calls["n"] == 1


def test_streaming_start_returns_run_id(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """POST /api/run should accept a kind+body, spawn a subprocess, and
    return a run_id we can subsequently cancel."""

    # Use a noop subprocess (true) to avoid actually spawning keeper-manifest.
    # `true` is on a different absolute path between Linux (/bin/true) and
    # macOS (/usr/bin/true), so resolve via PATH rather than hardcoding.
    import shutil
    import subprocess

    true_bin = shutil.which("true") or "/usr/bin/true"
    real_popen = subprocess.Popen

    def fake_popen(cmd, *args, **kwargs):  # noqa: ANN001, ANN201
        return real_popen([true_bin], *args, **kwargs)

    monkeypatch.setattr(subprocess, "Popen", fake_popen)

    res = client.post(
        "/api/run",
        json={
            "kind": "plan",
            "body": {"manifest": "examples/fake.yaml", "provider": "mock"},
        },
    )
    assert res.status_code == 200
    body = res.json()
    assert "run_id" in body
    assert body["kind"] == "plan"
    # P1-2: response includes a per-run stream_token decoupled from the
    # master KEEPER_MANIFEST_WEBUI_TOKEN. Master bearer must never appear in any URL.
    assert "stream_token" in body
    assert isinstance(body["stream_token"], str) and len(body["stream_token"]) >= 32
    cancel = client.post(f"/api/run/{body['run_id']}/cancel")
    assert cancel.status_code == 200


def test_streaming_stream_endpoint_requires_per_run_token(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P1-2: GET /api/run/<id>/stream must reject requests that lack the
    per-run stream_token. The master KEEPER_MANIFEST_WEBUI_TOKEN passed in the URL
    must NOT be accepted (it would defeat the no-master-bearer-in-URL
    invariant)."""

    import shutil
    import subprocess

    true_bin = shutil.which("true") or "/usr/bin/true"
    real_popen = subprocess.Popen

    def fake_popen(cmd, *args, **kwargs):  # noqa: ANN001, ANN201
        return real_popen([true_bin], *args, **kwargs)

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_TOKEN", "master-secret-do-not-leak")

    # POST /api/run requires master bearer (Authorization header).
    started = client.post(
        "/api/run",
        json={"kind": "plan", "body": {"manifest": "examples/fake.yaml", "provider": "mock"}},
        headers={"Authorization": "Bearer master-secret-do-not-leak"},
    )
    assert started.status_code == 200, started.text
    run_id = started.json()["run_id"]
    stream_token = started.json()["stream_token"]
    assert stream_token

    # GET /stream with the master bearer in the URL must be rejected
    # (it must not accept ?token= as the master, only ?stream_token=).
    bad = client.get(
        f"/api/run/{run_id}/stream?token=master-secret-do-not-leak",
    )
    assert bad.status_code == 401

    # GET /stream with no token at all is also rejected.
    none = client.get(f"/api/run/{run_id}/stream")
    assert none.status_code == 401

    # We deliberately do NOT exercise the success path with the per-run
    # token here — TestClient drains the StreamingResponse to completion,
    # which the SSE handler keeps alive until disconnect, so a happy-path
    # request would hang forever in pytest. The 401-on-master and
    # 401-on-missing assertions above are the security contract that
    # actually needs pinning. Happy path is exercised by the live smoke
    # test in webui-review-2026-05-07-disposition.md.


def test_host_header_dns_rebinding_rejected(client: TestClient) -> None:
    """P1-1: a request with Host: attacker.example must be rejected with
    421 even on the loopback bind. This is the DNS-rebinding mitigation."""

    res = client.get("/api/health", headers={"host": "attacker.example"})
    assert res.status_code == 421
    assert "DNS-rebinding" in res.json()["detail"]


def test_host_header_loopback_allowed(client: TestClient) -> None:
    for host in ("127.0.0.1", "localhost", "127.0.0.1:8765", "localhost:8765"):
        res = client.get("/api/health", headers={"host": host})
        assert res.status_code == 200, f"loopback host {host!r} was rejected"


def test_host_header_allowlist_extension(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_HOST_ALLOWLIST", "ops.example,alt.local")
    res = client.get("/api/health", headers={"host": "ops.example"})
    assert res.status_code == 200
    bad = client.get("/api/health", headers={"host": "attacker.example"})
    assert bad.status_code == 421


def test_streaming_unknown_kind_rejected(client: TestClient) -> None:
    res = client.post("/api/run", json={"kind": "wat", "body": {}})
    assert res.status_code == 400


def test_apply_invalidates_plan_cache(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = {"n": 0}

    def fake_run(args, *, parse_json=False, cwd=None, timeout=120):  # noqa: ANN001, ARG001
        calls["n"] += 1
        return srv.CommandResult(
            command=["keeper-manifest", *args],
            exit_code=0,
            stdout='{"summary": {"create": 0, "update": 0, "delete": 0, "conflict": 0, "noop": 1}}',
            stderr="",
            data={"summary": {"create": 0}},
            duration_ms=1,
        )

    monkeypatch.setattr(srv, "_run_keeper_manifest", fake_run)
    srv._plan_cache.clear()

    body = {"manifest": "examples/fake.yaml", "provider": "mock"}
    client.post("/api/plan", json=body)
    client.post("/api/apply", json={**body, "dry_run": True})
    after = client.post("/api/plan", json=body).json()
    assert after["cached"] is False


# ---------------------------------------------------------------------------
# v0.2.2 — advisor P2 hardening
# ---------------------------------------------------------------------------


def test_apply_dry_run_argv_collapsed(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """P2-7: apply argv must contain exactly one dry-run/auto-approve flag.

    Previously a three-branch if/elif/else could in theory append the same
    flag twice. The collapsed invariant is: if ack matches AND not dry_run
    -> --auto-approve; else --dry-run. Always exactly one mode flag."""

    captured: dict[str, list[str]] = {}

    def fake_run(args, *, parse_json=False, cwd=None, timeout=120):  # noqa: ANN001, ARG001
        captured["args"] = list(args)
        return srv.CommandResult(
            command=["keeper-manifest", *args],
            exit_code=0,
            stdout="",
            stderr="",
            data=None,
            duration_ms=1,
        )

    monkeypatch.setattr(srv, "_run_keeper_manifest", fake_run)

    body = {"manifest": "examples/fake.yaml", "provider": "mock"}

    # dry_run=True, no ack -> exactly one --dry-run, no --auto-approve.
    client.post("/api/apply", json={**body, "dry_run": True})
    assert captured["args"].count("--dry-run") == 1
    assert "--auto-approve" not in captured["args"]

    # dry_run=False, ack matches -> --auto-approve, no --dry-run.
    client.post("/api/apply", json={**body, "dry_run": False, "ack": "I understand"})
    assert "--auto-approve" in captured["args"]
    assert "--dry-run" not in captured["args"]

    # dry_run=False, no ack -> falls back to --dry-run (safety default).
    client.post("/api/apply", json={**body, "dry_run": False})
    assert captured["args"].count("--dry-run") == 1
    assert "--auto-approve" not in captured["args"]

    # Same matrix for /api/import.
    client.post("/api/import", json={**body, "dry_run": False, "ack": "I understand"})
    assert "--auto-approve" in captured["args"]
    client.post("/api/import", json={**body, "dry_run": True})
    assert captured["args"].count("--dry-run") == 1


def test_cors_drops_authorization_header_by_default(
    workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P2-8: when CORS is enabled, Authorization must NOT be in allow_headers
    by default (credentials=False makes it useless and makes accidental
    leakage to a CORS-allowed origin easier). KEEPER_MANIFEST_WEBUI_CORS_ALLOW_AUTH=1
    re-enables it for operators who actually need cross-origin auth."""

    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_CORS_ORIGINS", "https://ops.example")
    monkeypatch.delenv("KEEPER_MANIFEST_WEBUI_CORS_ALLOW_AUTH", raising=False)

    app = srv.create_app()
    cors = next(m for m in app.user_middleware if m.cls.__name__ == "CORSMiddleware")
    headers = cors.kwargs["allow_headers"]
    assert "Content-Type" in headers
    assert "Authorization" not in headers, (
        "default CORS posture must not allow Authorization header — "
        "set KEEPER_MANIFEST_WEBUI_CORS_ALLOW_AUTH=1 if you really need it"
    )

    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_CORS_ALLOW_AUTH", "1")
    app2 = srv.create_app()
    cors2 = next(m for m in app2.user_middleware if m.cls.__name__ == "CORSMiddleware")
    assert "Authorization" in cors2.kwargs["allow_headers"]


def test_get_app_is_lazy_and_cached(monkeypatch: pytest.MonkeyPatch) -> None:
    """P2-10: get_app() must build on first call (picking up current env)
    and return the same instance on subsequent calls. reset_app_cache()
    forces a rebuild so tests can flip env after import."""

    srv.reset_app_cache()
    a1 = srv.get_app()
    a2 = srv.get_app()
    assert a1 is a2, "get_app() must memoise"
    srv.reset_app_cache()
    a3 = srv.get_app()
    assert a3 is not a1, "reset_app_cache() must force a fresh build"


def test_module_app_is_lazy_proxy() -> None:
    """P2-10: the module-level ``app`` must be a lazy proxy, not the
    eagerly-constructed FastAPI from create_app(). Operators using
    ``uvicorn keeper_manifest_webui.server:app`` still get a working ASGI callable."""

    assert isinstance(srv.app, srv._LazyApp)
    # Forwarded attribute access still works (e.g. uvicorn introspects this).
    assert srv.app.version == "0.2.2"


def test_concurrent_run_cap_returns_429(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P2-5: when KEEPER_MANIFEST_WEBUI_MAX_ACTIVE_RUNS permits are exhausted,
    POST /api/run must fail-fast with HTTP 429.

    We don't spawn a long-running subprocess here — instead we exhaust the
    semaphore by manually acquiring its single permit before the request
    fires. This pins the route's behaviour without paying for a real child
    process or its SIGTERM grace period."""

    import asyncio

    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_MAX_ACTIVE_RUNS", "1")
    stream_mod._reset_run_semaphore_for_tests()

    # Pre-acquire the only permit so the next /api/run sees a saturated cap.
    # Run on a brand-new loop so we don't conflict with TestClient's loop.
    sem_loop = asyncio.new_event_loop()
    try:
        sem = stream_mod._get_run_semaphore()
        sem_loop.run_until_complete(sem.acquire())

        res = client.post(
            "/api/run",
            json={"kind": "plan", "body": {"manifest": "examples/fake.yaml", "provider": "mock"}},
        )
        assert res.status_code == 429, res.text
        assert "too many active runs" in res.json()["detail"]
    finally:
        sem_loop.close()


def test_registry_reap_helper_uses_call_later(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P2-4: _schedule_registry_reap must call loop.call_later with the TTL
    (we can't easily wait 5 minutes in a unit test; pin the contract instead)."""

    import asyncio

    captured: dict[str, float] = {}

    class _FakeLoop:
        def call_later(self, delay, callback):  # noqa: ANN001, ANN201
            captured["delay"] = delay
            captured["callback"] = callback

    monkeypatch.setattr(asyncio, "get_running_loop", lambda: _FakeLoop())

    registry: dict[str, object] = {}
    fake_run = type("_R", (), {"run_id": "abc", "_permit_released": False})()
    registry["abc"] = fake_run

    stream_mod._schedule_registry_reap(fake_run, registry)
    assert captured["delay"] == stream_mod._REGISTRY_TTL_SECONDS
    captured["callback"]()
    assert "abc" not in registry, "reap callback must drop the run from registry"
