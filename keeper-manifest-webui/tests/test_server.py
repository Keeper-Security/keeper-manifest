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

import json
import pathlib  # noqa: F401  (pathlib.Path used in annotations in the extended test section)
from pathlib import Path

import pytest

fastapi = pytest.importorskip("fastapi")
testclient = pytest.importorskip("fastapi.testclient")

from fastapi.testclient import TestClient  # noqa: E402

from keeper_manifest_webui import providers as provider_mod  # noqa: E402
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
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE", str(tmp_path))
    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_WORKSPACE", str(tmp_path))
    monkeypatch.delenv("KEEPER_MANIFEST_WEBUI_TOKEN", raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_WEBUI_CORS_ORIGINS", raising=False)
    (tmp_path / "examples").mkdir()
    # Minimal real-looking manifest: declare schema so list_manifests'
    # is_manifest sniffer recognises it (non-manifest YAMLs are now skipped).
    (tmp_path / "examples" / "fake.yaml").write_text(
        "schema: pam-environment.v1\nname: fake\n", encoding="utf-8"
    )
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


def test_index_html_sets_csp_header(client: TestClient) -> None:
    res = client.get("/")
    assert res.headers["content-security-policy"] == (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'"
    )


def test_index_uses_public_provider_defaults_only(client: TestClient) -> None:
    res = client.get("/")

    assert res.status_code == 200
    assert 'value="commander"' in res.text
    assert 'value="mock"' in res.text
    assert 'value="service"' in res.text
    assert "commander-msp" not in res.text
    assert "commander-acme" not in res.text
    assert "commander-lab" not in res.text


def test_providers_endpoint_lists_loaded_defaults(client: TestClient) -> None:
    res = client.get("/api/providers")

    assert res.status_code == 200
    names = [item["name"] for item in res.json()["providers"]]
    assert names[:3] == ["mock", "commander", "service"]


def test_custom_provider_config_merges_with_public_defaults(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config_path = tmp_path / "webui-providers.json"
    config_path.write_text(
        json.dumps(
            {
                "providers": {
                    "commander-client-hq": {
                        "label": "Client HQ",
                        "keeper_config": "/tmp/client-hq.json",
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_PROVIDERS_CONFIG", str(config_path))

    providers = provider_mod.load_providers_config(tmp_path / "package")

    assert list(providers)[:3] == ["mock", "commander", "service"]
    assert providers["commander-client-hq"]["label"] == "Client HQ"


def test_manifests_lists_yaml_under_root(client: TestClient) -> None:
    res = client.get("/api/manifests?root=examples")
    assert res.status_code == 200
    files = res.json()["files"]
    assert any(f["path"] == "examples/fake.yaml" for f in files)
    # New behaviour: family is sniffed from `schema:` so a real manifest no
    # longer reports an empty family. Non-manifest YAMLs are filtered out
    # entirely (covered by test_manifests_skips_non_manifest_yamls).
    assert files[0]["family"] == "pam-environment.v1"


def test_manifests_skips_non_manifest_yamls(client: TestClient, workspace: Path) -> None:
    """Regression: docker-compose, GitHub Actions, and other non-manifest
    YAMLs that happen to live under examples/ must NOT appear in the
    manifest listing — only files with `schema:` or legacy PAM markers.

    Reviewer-facing bug: pre-fix the WebUI surfaced examples/ci/github-actions.yml
    and examples/msp-demo/compose/gw-*.yml which would fail to validate
    with confusing 'must declare schema' errors.
    """
    examples = workspace / "examples"
    (examples / "ci").mkdir(parents=True, exist_ok=True)
    (examples / "compose").mkdir(parents=True, exist_ok=True)
    # docker-compose YAML — has version: "3.8" which deliberately does NOT
    # match the legacy-PAM `version: "1"` heuristic.
    (examples / "compose" / "docker-compose.yml").write_text(
        'version: "3.8"\nservices:\n  web:\n    image: nginx\n',
        encoding="utf-8",
    )
    # GitHub Actions workflow.
    (examples / "ci" / "ci.yml").write_text(
        "name: ci\non:\n  push:\nbranches: [main]\n",
        encoding="utf-8",
    )
    # Keeper-manifest with schema: — must still appear.
    (examples / "real-manifest.yaml").write_text(
        "schema: pam-environment.v1\nname: real\n",
        encoding="utf-8",
    )
    # Legacy PAM with version: "1" + name — must still appear.
    (examples / "legacy-pam.yaml").write_text(
        'version: "1"\nname: legacy-pam-example\n',
        encoding="utf-8",
    )

    res = client.get("/api/manifests", params={"root": "examples", "limit": "100"})
    assert res.status_code == 200
    paths = {f["path"] for f in res.json()["files"]}

    assert "examples/real-manifest.yaml" in paths
    assert "examples/legacy-pam.yaml" in paths
    assert "examples/compose/docker-compose.yml" not in paths
    assert "examples/ci/ci.yml" not in paths

    # Family sniff sanity-check: legacy PAM gets a recognisable family.
    by_path = {f["path"]: f for f in res.json()["files"]}
    assert by_path["examples/real-manifest.yaml"]["family"] == "pam-environment.v1"
    assert "legacy" in by_path["examples/legacy-pam.yaml"]["family"].lower()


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


def test_token_gate_accepts_http_basic_for_pam_rbi_autofill(
    workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Keeper PAM `pamRemoteBrowser` records autofill auth via their
    `httpCredentialsUid` login record using HTTP Basic. The server treats the
    Basic password portion as the bearer so RBI launches work without the
    reviewer ever seeing the token. Username is informational and not
    validated."""
    import base64

    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_TOKEN", "supersecret")
    client = TestClient(srv.create_app(), base_url="http://localhost")

    def basic(user: str, password: str) -> str:
        return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()

    res = client.get("/api/orient", headers={"Authorization": basic("webui", "supersecret")})
    assert res.status_code == 200

    res = client.get("/api/orient", headers={"Authorization": basic("anything", "supersecret")})
    assert res.status_code == 200

    res = client.get("/api/orient", headers={"Authorization": basic("webui", "wrong")})
    assert res.status_code == 401

    res = client.get("/api/orient", headers={"Authorization": "Basic !!!notbase64"})
    assert res.status_code == 401

    res = client.get(
        "/api/orient", headers={"Authorization": "Basic " + base64.b64encode(b"nocolon").decode()}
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
    must come back marked cached without invoking _run_km again."""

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


def test_cross_origin_apply_rejected(client: TestClient) -> None:
    res = client.post(
        "/api/apply",
        headers={"Origin": "https://evil.example"},
        json={"manifest": "examples/fake.yaml", "provider": "mock", "dry_run": True},
    )
    assert res.status_code == 403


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
    assert srv.app.version == srv._webui_version()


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

    monkeypatch.setattr(asyncio, "get_running_loop", _FakeLoop)

    registry: dict[str, object] = {}
    fake_run = type("_R", (), {"run_id": "abc", "_permit_released": False})()
    registry["abc"] = fake_run

    stream_mod._schedule_registry_reap(fake_run, registry)
    assert captured["delay"] == stream_mod._REGISTRY_TTL_SECONDS
    captured["callback"]()
    assert "abc" not in registry, "reap callback must drop the run from registry"


# ===========================================================================
# New coverage-gap tests — v0.2.2 deep-audit additions
# ===========================================================================

import os  # noqa: E402, I001 (appended to existing module)
import subprocess  # noqa: E402


# ---------------------------------------------------------------------------
# Tunable helpers
# ---------------------------------------------------------------------------


def test_timeout_for_env_override(monkeypatch: pytest.MonkeyPatch) -> None:
    """KEEPER_MANIFEST_WEBUI_TIMEOUT_<KIND> overrides the default timeout."""
    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_TIMEOUT_PLAN", "999")
    assert srv._timeout_for("plan") == 999


def test_timeout_for_invalid_env_uses_default(monkeypatch: pytest.MonkeyPatch) -> None:
    """Non-integer env override falls back to the built-in default."""
    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_TIMEOUT_PLAN", "not-a-number")
    assert srv._timeout_for("plan") == srv._DEFAULT_TIMEOUTS["plan"]


def test_webui_command_json_max_bytes_default() -> None:
    """_webui_command_json_max_bytes() returns the sentinel or env-driven int."""
    val = srv._webui_command_json_max_bytes()
    assert isinstance(val, int) and val > 0


def test_webui_command_json_max_depth_default() -> None:
    val = srv._webui_command_json_max_depth()
    assert isinstance(val, int) and val > 0


# ---------------------------------------------------------------------------
# _resolve_workspace / _resolve_manifest edge cases
# ---------------------------------------------------------------------------


def test_resolve_workspace_cwd_when_no_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Without workspace env, workspace resolves to a usable absolute directory."""
    monkeypatch.delenv("KEEPER_MANIFEST_WORKSPACE", raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_WEBUI_WORKSPACE", raising=False)
    ws = srv._resolve_workspace()
    assert ws.is_absolute()


def test_resolve_workspace_repo_fallback_when_cwd_is_root(monkeypatch: pytest.MonkeyPatch) -> None:
    """Demo launches from / should still land on this checkout when editable."""
    monkeypatch.delenv("KEEPER_MANIFEST_WORKSPACE", raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_WEBUI_WORKSPACE", raising=False)
    monkeypatch.setattr(srv.Path, "cwd", staticmethod(lambda: Path("/")))

    ws = srv._resolve_workspace()

    assert (ws / "examples").is_dir()
    assert (ws / "keeper_manifest").is_dir()


def test_resolve_workspace_uses_keeper_manifest_workspace_env(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE", str(tmp_path))
    monkeypatch.delenv("KEEPER_MANIFEST_WEBUI_WORKSPACE", raising=False)

    assert srv._resolve_workspace() == tmp_path.resolve()


def test_resolve_manifest_empty_path_returns_400(client: TestClient) -> None:
    """Empty manifest path must return 400, not 500."""
    res = client.get("/api/manifest", params={"path": ""})
    assert res.status_code == 400
    assert "required" in res.json()["detail"].lower()


def test_resolve_manifest_missing_file_returns_404(client: TestClient) -> None:
    res = client.get("/api/manifest", params={"path": "examples/no-such-file.yaml"})
    assert res.status_code == 404


def test_resolve_manifest_not_a_file_returns_400(client: TestClient, workspace: Path) -> None:
    (workspace / "examples" / "adir").mkdir()
    res = client.get("/api/manifest", params={"path": "examples/adir"})
    # adir has no recognised extension → 400 on extension check before the is_file check
    assert res.status_code == 400


def test_resolve_manifest_directory_with_yaml_extension(
    client: TestClient, workspace: Path
) -> None:
    """A directory whose name ends in .yaml should return 400 (not a file)."""
    (workspace / "examples" / "mydir.yaml").mkdir()
    res = client.get("/api/manifest", params={"path": "examples/mydir.yaml"})
    assert res.status_code == 400


# ---------------------------------------------------------------------------
# _run_keeper_manifest error paths
# ---------------------------------------------------------------------------


def test_cache_put_evicts_stale_and_oldest_entries(monkeypatch: pytest.MonkeyPatch) -> None:
    now = 5000.0
    monkeypatch.setattr(srv.time, "monotonic", lambda: now)
    srv._plan_cache.clear()
    stale = srv.CommandResult(
        command=["keeper-manifest", "plan"], exit_code=0, stdout="", stderr="", duration_ms=1
    )
    fresh = srv.CommandResult(
        command=["keeper-manifest", "plan"], exit_code=0, stdout="", stderr="", duration_ms=1
    )
    srv._plan_cache["stale"] = srv._CachedPlan(
        timestamp=now - srv._PLAN_TTL_SECONDS - 1, result=stale
    )
    for idx in range(128):
        srv._plan_cache[f"keep-{idx}"] = srv._CachedPlan(timestamp=now + idx, result=fresh)
    srv._cache_put("new", fresh)
    assert "stale" not in srv._plan_cache
    assert len(srv._plan_cache) == 128
    assert "keep-0" not in srv._plan_cache
    assert "new" in srv._plan_cache


def test_resolve_workspace_dir_reuses_workspace_guard(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE", str(tmp_path))
    target = tmp_path / "examples"
    target.mkdir()
    assert srv._resolve_workspace_dir("examples") == target.resolve()
    with pytest.raises(Exception, match="path must be within workspace"):
        srv._resolve_workspace_dir("../escape")


def test_run_keeper_manifest_file_not_found_returns_500(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If the CLI binary is missing, any action endpoint returns 500."""

    def _raise_not_found(*args, **kwargs):
        raise FileNotFoundError("keeper-manifest not found")

    monkeypatch.setattr(subprocess, "run", _raise_not_found)
    res = client.post(
        "/api/validate",
        json={"manifest": "examples/fake.yaml", "provider": "mock"},
    )
    assert res.status_code == 500
    assert "CLI not found" in res.json()["detail"]


def test_run_keeper_manifest_timeout_returns_504(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If the CLI command times out, the endpoint returns 504."""

    def _raise_timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd=["keeper-manifest"], timeout=30)

    monkeypatch.setattr(subprocess, "run", _raise_timeout)
    res = client.post(
        "/api/validate",
        json={"manifest": "examples/fake.yaml", "provider": "mock"},
    )
    assert res.status_code == 504
    assert "timed out" in res.json()["detail"].lower()


# ---------------------------------------------------------------------------
# _maybe_parse_json
# ---------------------------------------------------------------------------


def test_maybe_parse_json_empty_returns_none() -> None:
    assert srv._maybe_parse_json("") is None
    assert srv._maybe_parse_json("   ") is None


def test_maybe_parse_json_valid_json() -> None:
    result = srv._maybe_parse_json('{"key": "value"}')
    assert result == {"key": "value"}


def test_maybe_parse_json_extracts_embedded_object() -> None:
    """Text with a JSON object embedded after a preamble should still parse."""
    text = 'Some preamble text\n{"exit": 0, "data": []}'
    result = srv._maybe_parse_json(text)
    assert result is not None
    assert result["exit"] == 0


def test_maybe_parse_json_extracts_embedded_array() -> None:
    text = "preamble\n[1, 2, 3]"
    result = srv._maybe_parse_json(text)
    assert result == [1, 2, 3]


def test_maybe_parse_json_unparseable_returns_none() -> None:
    assert srv._maybe_parse_json("not json at all, no brackets") is None


# ---------------------------------------------------------------------------
# _provider_args with folder_uid
# ---------------------------------------------------------------------------


def test_provider_args_with_folder_uid() -> None:
    args = srv._provider_args("commander", "folder-abc-123")
    assert "--folder-uid" in args
    assert "folder-abc-123" in args


def test_provider_args_without_folder_uid() -> None:
    args = srv._provider_args("mock", None)
    assert "--folder-uid" not in args


def test_webui_invalid_provider_returns_400(client: TestClient) -> None:
    res = client.post(
        "/api/plan",
        json={"manifest": "examples/fake.yaml", "provider": "../../etc/passwd"},
    )

    assert res.status_code == 400
    assert res.json() == {"error": "invalid provider"}


def test_multi_tenant_providers_translation_and_config(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify that custom multi-tenant providers are translated to 'commander' in subprocess args

    and set KEEPER_CONFIG correctly in the environment.
    """
    import subprocess

    from keeper_manifest_webui import server as srv_mod

    captured_cmd = []
    captured_env = {}

    class FakeCompletedProcess:
        returncode = 0
        stdout = "{}"
        stderr = ""

    def fake_run(
        cmd, *, capture_output=True, text=True, timeout=120, cwd=None, check=False, env=None
    ):
        nonlocal captured_cmd, captured_env
        captured_cmd = cmd
        captured_env = env
        return FakeCompletedProcess()

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(
        srv_mod,
        "_PROVIDERS_CONFIG",
        {
            "commander-msp": {"keeper_config": "/tmp/keeper-msp-config.json"},
            "commander-lab": {"keeper_config": "/tmp/keeper-lab-config.json"},
            "commander-client-hq": {"keeper_config": "/tmp/keeper-msp-config.json"},
        },
    )

    # Test commander-msp
    srv_mod._run_keeper_manifest(["--provider", "commander-msp", "plan"])
    assert "commander" in captured_cmd
    assert "commander-msp" not in captured_cmd
    assert captured_env.get("KEEPER_CONFIG") == "/tmp/keeper-msp-config.json"

    # Test commander-lab
    srv_mod._run_keeper_manifest(["--provider", "commander-lab", "plan"])
    assert "commander" in captured_cmd
    assert "commander-lab" not in captured_cmd
    assert captured_env.get("KEEPER_CONFIG") == "/tmp/keeper-lab-config.json"

    # Test custom managed-company provider
    srv_mod._run_keeper_manifest(["--provider", "commander-client-hq", "plan"])
    assert "commander" in captured_cmd
    assert "commander-client-hq" not in captured_cmd
    assert captured_env.get("KEEPER_CONFIG") == "/tmp/keeper-msp-config.json"


def test_reports_auto_append_target_mc(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify that reports automatically append --target-mc based on the custom provider."""
    captured_args = []

    def fake_run(args, *, parse_json=False, cwd=None, timeout=120):
        nonlocal captured_args
        captured_args = args
        return srv.CommandResult(
            command=["keeper-manifest"] + args,
            exit_code=0,
            stdout="{}",
            stderr="",
            data={},
            duration_ms=10,
        )

    monkeypatch.setattr(srv, "_run_keeper_manifest", fake_run)
    monkeypatch.setattr(
        srv,
        "_PROVIDERS_CONFIG",
        {
            "mock": {},
            "commander": {},
            "commander-client-east": {
                "keeper_config": "/tmp/keeper-msp-config.json",
                "target_mc": "Client East",
            },
            "commander-msp": {"keeper_config": "/tmp/keeper-msp-config.json"},
        },
    )
    monkeypatch.setattr(srv, "_ALLOWED_PROVIDERS", frozenset(srv._PROVIDERS_CONFIG))

    # custom managed-company report
    res = client.post(
        "/api/report",
        json={"kind": "password-report", "provider": "commander-client-east"},
    )
    assert res.status_code == 200
    assert "--target-mc" in captured_args
    assert "Client East" in captured_args

    # commander-msp report does NOT have --target-mc
    client.post(
        "/api/report",
        json={"kind": "password-report", "provider": "commander-msp"},
    )
    assert "--target-mc" not in captured_args


# ---------------------------------------------------------------------------
# Report endpoint optional args
# ---------------------------------------------------------------------------


def test_report_with_optional_flags(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """Quiet, node, rebuild, and record-details flags must appear in the CLI args."""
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
        "/api/report",
        json={
            "kind": "password-report",
            "provider": "commander",
            "quiet": True,
            "node": "root/subfolder",
            "rebuild": True,
            "record_details": True,
            "sanitize_uids": False,
        },
    )
    assert res.status_code == 200
    assert "--quiet" in captured["args"]
    assert "--node" in captured["args"]
    assert "root/subfolder" in captured["args"]
    assert "--rebuild" in captured["args"]
    assert "--record-details" in captured["args"]
    assert "--sanitize-uids" not in captured["args"]
    assert "--json" not in captured["args"]  # password-report does not support or need --json


def test_report_json_arg_selective(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """Some report kinds support/require --json, others do not.

    Verify that we append --json for ksm-usage but not for password-report.
    """
    captured: dict[str, list[str]] = {}

    def fake_run(args, *, parse_json=False, cwd=None, timeout=120):  # noqa: ANN001, ARG001
        captured["args"] = list(args)
        return srv.CommandResult(
            command=["keeper-manifest", *args],
            exit_code=0,
            stdout="{}",
            stderr="",
            data={},
            duration_ms=1,
        )

    monkeypatch.setattr(srv, "_run_keeper_manifest", fake_run)

    # 1. ksm-usage supports and requires --json to output json
    res = client.post(
        "/api/report",
        json={
            "kind": "ksm-usage",
            "provider": "commander",
        },
    )
    assert res.status_code == 200
    assert "--json" in captured["args"]

    # 2. compliance-report outputs json by default and has no --json option
    res = client.post(
        "/api/report",
        json={
            "kind": "compliance-report",
            "provider": "commander",
        },
    )
    assert res.status_code == 200
    assert "--json" not in captured["args"]


# ---------------------------------------------------------------------------
# Token injection into served HTML
# ---------------------------------------------------------------------------


def test_index_html_does_not_embed_bearer_token(
    workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When KEEPER_MANIFEST_WEBUI_TOKEN is set, the HTML must not expose it."""
    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_TOKEN", "my-test-token")
    c = TestClient(srv.create_app(), base_url="http://localhost")

    for route in ("/", "/demo"):
        res = c.get(route)
        assert res.status_code == 200
        assert "my-test-token" not in res.text
        assert "window.__WEBUI_" not in res.text


# ---------------------------------------------------------------------------
# run() entrypoint — token path
# ---------------------------------------------------------------------------


def test_run_with_token_sets_env_and_calls_uvicorn(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """run() with token= must store it in KEEPER_MANIFEST_WEBUI_TOKEN and call uvicorn.run."""
    import importlib
    import types

    called: dict[str, object] = {}

    fake_uvicorn = types.ModuleType("uvicorn")
    fake_uvicorn.run = lambda *a, **kw: called.update({"ran": True, **kw})  # type: ignore[attr-defined]

    monkeypatch.setitem(
        importlib.import_module("sys").modules,  # type: ignore[arg-type]
        "uvicorn",
        fake_uvicorn,
    )
    monkeypatch.delenv("KEEPER_MANIFEST_WEBUI_TOKEN", raising=False)

    srv.run(host="127.0.0.1", port=9999, token="injected-token")
    assert os.environ.get("KEEPER_MANIFEST_WEBUI_TOKEN") == "injected-token"
    assert called.get("ran") is True


# ---------------------------------------------------------------------------
# _LazyApp proxy attribute forwarding
# ---------------------------------------------------------------------------


def test_lazy_app_forwards_unknown_attribute() -> None:
    """_LazyApp.__getattr__ must forward to the real FastAPI app."""
    srv.reset_app_cache()
    lazy = srv._LazyApp()
    # FastAPI exposes .version and .title.
    assert lazy.version == srv.get_app().version
    assert lazy.title == srv.get_app().title


# ---------------------------------------------------------------------------
# Legacy registry helpers (direct unit coverage)
# ---------------------------------------------------------------------------


def test_registry_helpers_roundtrip() -> None:
    """_registry_get/put/pop work on the module-level _runs dict."""

    proc = subprocess.Popen(  # noqa: S603
        ["true"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        run = srv._StreamingRun(
            run_id="legacy-test",
            process=proc,
            started=0.0,
        )
        srv._registry_put(run)
        assert srv._registry_get("legacy-test") is run
        srv._registry_pop("legacy-test")
        assert srv._registry_get("legacy-test") is None
    finally:
        proc.terminate()
        proc.wait()


# ---------------------------------------------------------------------------
# Orient endpoint calls keeper-manifest orient
# ---------------------------------------------------------------------------


def test_orient_calls_keeper_manifest_orient(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """GET /api/orient must invoke 'keeper-manifest orient' and return a CommandResult."""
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
    res = client.get("/api/orient")
    assert res.status_code == 200
    assert "orient" in captured["args"]


# ---------------------------------------------------------------------------
# Health endpoint structure
# ---------------------------------------------------------------------------


def test_health_endpoint_ok_field(client: TestClient) -> None:
    res = client.get("/api/health")
    assert res.status_code == 200
    body = res.json()
    assert body["ok"] is True
    assert "workspace" in body
    assert "version" in body


# ---------------------------------------------------------------------------
# Apply ack: verify wrong ack always falls back to --dry-run (not an error)
# ---------------------------------------------------------------------------


def test_apply_requires_ack_literal_for_auto_approve(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only the exact literal 'I understand' triggers --auto-approve."""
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

    for bad_ack in ("i understand", "I Understand", "yes", None, ""):
        res = client.post(
            "/api/apply",
            json={
                "manifest": "examples/fake.yaml",
                "provider": "mock",
                "dry_run": False,
                "ack": bad_ack,
            },
        )
        assert res.status_code == 200, f"bad_ack={bad_ack!r} should return 200, not error"
        assert "--dry-run" in captured["args"], f"bad_ack={bad_ack!r} must force --dry-run"
        assert "--auto-approve" not in captured["args"], f"bad_ack={bad_ack!r} must not approve"


# ---------------------------------------------------------------------------
# Validate endpoint with provider + folder_uid
# ---------------------------------------------------------------------------


def test_validate_with_provider_and_folder_uid(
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
        "/api/validate",
        json={
            "manifest": "examples/fake.yaml",
            "provider": "commander",
            "folder_uid": "uid-xyz",
        },
    )
    assert res.status_code == 200
    assert "--folder-uid" in captured["args"]
    assert "uid-xyz" in captured["args"]


# ---------------------------------------------------------------------------
# Manifest write: Pydantic max_length validation
# ---------------------------------------------------------------------------


def test_manifest_write_oversized_content_returns_422(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Content exceeding the Pydantic max_length constraint returns 422."""
    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_ENABLE_WRITES", "1")
    big = "x" * (1_048_576 + 1)
    res = client.put(
        "/api/manifest",
        json={"path": "examples/new.yaml", "content": big},
    )
    assert res.status_code == 422


# ---------------------------------------------------------------------------
# Manifest listing edge cases
# ---------------------------------------------------------------------------


def test_manifests_root_escapes_workspace_returns_400(client: TestClient) -> None:
    res = client.get("/api/manifests", params={"root": "../../etc"})
    assert res.status_code == 400


def test_manifests_nonexistent_root_returns_empty(client: TestClient) -> None:
    res = client.get("/api/manifests", params={"root": "no-such-dir"})
    assert res.status_code == 200
    assert res.json()["files"] == []


# ---------------------------------------------------------------------------
# keeper_manifest_executable in server.py (not stream.py)
# ---------------------------------------------------------------------------


def test_server_keeper_manifest_executable_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    import shutil
    import sys

    monkeypatch.setattr(shutil, "which", lambda _: None)
    result = srv._keeper_manifest_executable()
    assert result == [sys.executable, "-m", "keeper_manifest"]


# ===========================================================================
# v0.2.2 deep-audit — additional gap-fill tests
# ===========================================================================

# ---------------------------------------------------------------------------
# _keeper_manifest_executable success path (line 230)
# ---------------------------------------------------------------------------


def test_keeper_manifest_executable_which_success_path(monkeypatch: pytest.MonkeyPatch) -> None:
    """When shutil.which finds the binary, return [cli] (the success branch)."""
    import shutil as _shutil

    monkeypatch.setattr(_shutil, "which", lambda _: "/usr/local/bin/keeper-manifest")
    result = srv._keeper_manifest_executable()
    assert result == ["/usr/local/bin/keeper-manifest"]


# ---------------------------------------------------------------------------
# _maybe_parse_json inner-loop exception path (lines 303-304)
# ---------------------------------------------------------------------------


def test_maybe_parse_json_inner_loop_bad_json_continues() -> None:
    """Text where the first '{' yields unparseable JSON triggers lines 303-304.

    The outer try fails (not valid JSON overall), then the inner loop finds '{'
    but parsing from that position also fails → the except continue fires and
    the function falls through to return None."""
    # "prefix {bad json..." — not valid JSON anywhere.
    result = srv._maybe_parse_json("prefix {bad json without closing brace")
    assert result is None


# ---------------------------------------------------------------------------
# _cache_get stale entry (lines 359-360)
# ---------------------------------------------------------------------------


def test_cache_get_stale_entry_returns_none(monkeypatch: pytest.MonkeyPatch) -> None:
    """A cache entry older than _PLAN_TTL_SECONDS must be evicted and None returned."""
    key = "synthetic-test-key-stale"
    stale_result = srv.CommandResult(
        command=["keeper-manifest"],
        exit_code=0,
        stdout="",
        stderr="",
        data=None,
        duration_ms=1,
    )
    # Insert an entry with a timestamp far in the past (stale).
    srv._plan_cache[key] = srv._CachedPlan(
        timestamp=0.0,  # epoch — definitely older than TTL
        result=stale_result,
    )
    try:
        result = srv._cache_get(key)
        assert result is None, "stale entry must return None"
        assert key not in srv._plan_cache, "stale entry must be evicted"
    finally:
        srv._plan_cache.pop(key, None)


# ---------------------------------------------------------------------------
# _host_allowed edge cases (lines 456, 461)
# ---------------------------------------------------------------------------


def test_host_allowed_none_header_returns_false() -> None:
    """None or empty host header must be immediately rejected (line 456)."""
    assert srv._host_allowed(None) is False
    assert srv._host_allowed("") is False


def test_host_allowed_ipv6_bracket_syntax() -> None:
    """IPv6 bracket host like [::1]:port triggers the bracket-parse branch (line 461)."""
    assert srv._host_allowed("[::1]:8765") is True
    assert srv._host_allowed("[::1]") is True


# ---------------------------------------------------------------------------
# /api/doctor — missing-package paths (lines 559-560, 579-580)
# ---------------------------------------------------------------------------


def test_doctor_missing_keepercommander(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If keepercommander is absent, doctor row shows status=fail (lines 559-560)."""
    from importlib import metadata as _meta

    real_version = _meta.version

    def fake_version(name: str) -> str:
        if name == "keepercommander":
            raise _meta.PackageNotFoundError(name)
        return real_version(name)

    monkeypatch.setattr(_meta, "version", fake_version)
    res = client.get("/api/doctor")
    assert res.status_code == 200
    rows = {r["check"]: r for r in res.json()["rows"]}
    assert rows["keepercommander"]["status"] == "fail"
    assert rows["keepercommander"]["value"] == "missing"


def test_doctor_missing_keeper_manifest_package(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If keeper-manifest is absent, doctor row shows status=warn (lines 579-580)."""
    from importlib import metadata as _meta

    real_version = _meta.version

    def fake_version(name: str) -> str:
        if name == "keeper-manifest":
            raise _meta.PackageNotFoundError(name)
        return real_version(name)

    monkeypatch.setattr(_meta, "version", fake_version)
    res = client.get("/api/doctor")
    assert res.status_code == 200
    rows = {r["check"]: r for r in res.json()["rows"]}
    assert rows["keeper-manifest"]["status"] == "warn"
    assert rows["keeper-manifest"]["value"] == "unknown"


# ---------------------------------------------------------------------------
# /api/manifests — stat failure skip + limit break (lines 642-643, 651)
# ---------------------------------------------------------------------------


def test_manifest_listing_stat_failure_skips_file(
    client: TestClient, workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If stat() raises OSError for a file, that file is skipped (lines 642-643)."""
    import pathlib as _pathlib

    target = workspace / "examples" / "stat-fail.yaml"
    target.write_text("x: 1", encoding="utf-8")

    real_stat = _pathlib.Path.stat

    def fake_stat(self: _pathlib.Path, **kwargs):  # type: ignore[override]
        if self.name == "stat-fail.yaml":
            raise OSError("simulated stat failure")
        return real_stat(self, **kwargs)

    monkeypatch.setattr(_pathlib.Path, "stat", fake_stat)
    res = client.get("/api/manifests", params={"root": "examples"})
    assert res.status_code == 200
    paths = [f["path"] for f in res.json()["files"]]
    assert not any("stat-fail.yaml" in p for p in paths)


def test_manifest_listing_limit_truncates(client: TestClient, workspace: Path) -> None:
    """Listing stops at `limit` entries (line 651)."""
    for i in range(3):
        # Real-looking manifest content so the new is_manifest filter doesn't skip them.
        (workspace / "examples" / f"extra-{i}.yaml").write_text(
            f"schema: pam-environment.v1\nname: extra-{i}\n", encoding="utf-8"
        )
    res = client.get("/api/manifests", params={"root": "examples", "limit": "1"})
    assert res.status_code == 200
    assert len(res.json()["files"]) == 1


# ---------------------------------------------------------------------------
# /api/manifest GET — OSError from read_text_limited (lines 667-669)
# ---------------------------------------------------------------------------


def test_manifest_read_os_error(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """If read_text_limited raises OSError, the endpoint returns 500 (lines 668-669)."""

    def _raise_os(*args, **kwargs):
        raise OSError("permission denied")

    monkeypatch.setattr(srv, "read_text_limited", _raise_os)
    res = client.get("/api/manifest", params={"path": "examples/fake.yaml"})
    assert res.status_code == 500
    assert "read failed" in res.json()["detail"]


def test_manifest_read_resource_limit_error_non_exceed(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """ResourceLimitError without 'exceed' in message → 500 (not 413) (line 667)."""
    from keeper_manifest.core.resource_limits import ResourceLimitError

    def _raise_rl(*args, **kwargs):
        raise ResourceLimitError("some other resource limit hit")

    monkeypatch.setattr(srv, "read_text_limited", _raise_rl)
    res = client.get("/api/manifest", params={"path": "examples/fake.yaml"})
    assert res.status_code == 500
    assert "read failed" in res.json()["detail"]


# ---------------------------------------------------------------------------
# /api/manifest PUT — atomic temp-file cleanup on replace failure (lines 705-708)
# ---------------------------------------------------------------------------


def test_manifest_write_atomic_tmp_cleanup_on_replace_failure(
    workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If tmp.replace() fails, the .tmp file is cleaned up in the finally block (lines 705-706)."""
    import pathlib as _pathlib

    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_ENABLE_WRITES", "1")
    # Use raise_server_exceptions=False so the 500 response is captured.
    tc = TestClient(srv.create_app(), base_url="http://localhost", raise_server_exceptions=False)

    real_replace = _pathlib.Path.replace

    def fake_replace(self: _pathlib.Path, target):  # type: ignore[override]
        if str(self).endswith(".tmp"):
            raise OSError("replace failed")
        return real_replace(self, target)

    monkeypatch.setattr(_pathlib.Path, "replace", fake_replace)

    res = tc.put(
        "/api/manifest",
        json={"path": "examples/cleanup-test.yaml", "content": "x: 1"},
    )
    assert res.status_code == 500
    tmp_path = workspace / "examples" / "cleanup-test.yaml.tmp"
    assert not tmp_path.exists(), "temp file must be cleaned up even after replace() failure"


def test_manifest_write_tmp_unlink_failure_swallowed(
    workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If both replace() and unlink() raise OSError, unlink error is swallowed (lines 707-708)."""
    import pathlib as _pathlib

    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_ENABLE_WRITES", "1")
    tc = TestClient(srv.create_app(), base_url="http://localhost", raise_server_exceptions=False)

    real_replace = _pathlib.Path.replace
    real_unlink = _pathlib.Path.unlink

    def fake_replace(self: _pathlib.Path, target):  # type: ignore[override]
        if str(self).endswith(".tmp"):
            raise OSError("replace failed")
        return real_replace(self, target)

    def fake_unlink(self: _pathlib.Path, missing_ok: bool = False) -> None:
        if str(self).endswith(".tmp"):
            raise OSError("unlink also failed")
        return real_unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(_pathlib.Path, "replace", fake_replace)
    monkeypatch.setattr(_pathlib.Path, "unlink", fake_unlink)

    # Both replace and unlink fail — the endpoint must still return 500 (not crash with
    # an unhandled OSError from unlink) because the except OSError: pass swallows it.
    res = tc.put(
        "/api/manifest",
        json={"path": "examples/unlink-fail-test.yaml", "content": "x: 1"},
    )
    assert res.status_code == 500


# ---------------------------------------------------------------------------
# /api/validate — optional flags (lines 722, 724)
# ---------------------------------------------------------------------------


def test_validate_with_online_flag(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """online=True appends --online to the CLI args (line 722)."""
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
        "/api/validate",
        json={"manifest": "examples/fake.yaml", "provider": "mock", "online": True},
    )
    assert res.status_code == 200
    assert "--online" in captured["args"]


def test_validate_with_emit_canonical_flag(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """emit_canonical=True appends --emit-canonical to the CLI args (line 724)."""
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
        "/api/validate",
        json={"manifest": "examples/fake.yaml", "provider": "mock", "emit_canonical": True},
    )
    assert res.status_code == 200
    assert "--emit-canonical" in captured["args"]


# ---------------------------------------------------------------------------
# /api/plan — allow_delete flag (line 741)
# ---------------------------------------------------------------------------


def test_plan_with_allow_delete_flag(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """allow_delete=True appends --allow-delete to the plan CLI args (line 741)."""
    captured: dict[str, list[str]] = {}

    def fake_run(args, *, parse_json=False, cwd=None, timeout=120):  # noqa: ANN001, ARG001
        captured["args"] = list(args)
        return srv.CommandResult(
            command=["keeper-manifest", *args],
            exit_code=0,
            stdout='{"summary": {"create": 0, "update": 0, "delete": 0, "conflict": 0, "noop": 0}}',
            stderr="",
            data={"summary": {"create": 0, "update": 0, "delete": 0, "conflict": 0, "noop": 0}},
            duration_ms=1,
        )

    monkeypatch.setattr(srv, "_run_keeper_manifest", fake_run)
    srv._plan_cache.clear()
    res = client.post(
        "/api/plan",
        json={"manifest": "examples/fake.yaml", "provider": "mock", "allow_delete": True},
    )
    assert res.status_code == 200
    assert "--allow-delete" in captured["args"]


# ---------------------------------------------------------------------------
# /api/diff — complete endpoint (lines 750-763)
# ---------------------------------------------------------------------------


def test_diff_endpoint_basic(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """POST /api/diff uses plan --json for structured field-level UI."""
    captured: dict[str, list[str]] = {}

    def fake_run(args, *, parse_json=False, cwd=None, timeout=120):  # noqa: ANN001, ARG001
        captured["args"] = list(args)
        return srv.CommandResult(
            command=["keeper-manifest", *args],
            exit_code=0,
            stdout="",
            stderr="",
            data={"summary": {}, "changes": []},
            duration_ms=1,
        )

    monkeypatch.setattr(srv, "_run_keeper_manifest", fake_run)
    res = client.post(
        "/api/diff",
        json={"manifest": "examples/fake.yaml", "provider": "mock"},
    )
    assert res.status_code == 200
    assert "plan" in captured["args"]
    assert "--json" in captured["args"]


def test_diff_with_allow_delete_flag(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """allow_delete=True appends --allow-delete to the structured-diff plan args."""
    captured: dict[str, list[str]] = {}

    def fake_run(args, *, parse_json=False, cwd=None, timeout=120):  # noqa: ANN001, ARG001
        captured["args"] = list(args)
        return srv.CommandResult(
            command=["keeper-manifest", *args],
            exit_code=0,
            stdout="",
            stderr="",
            data={"summary": {}, "changes": []},
            duration_ms=1,
        )

    monkeypatch.setattr(srv, "_run_keeper_manifest", fake_run)
    res = client.post(
        "/api/diff",
        json={"manifest": "examples/fake.yaml", "provider": "mock", "allow_delete": True},
    )
    assert res.status_code == 200
    assert "--allow-delete" in captured["args"]


# ---------------------------------------------------------------------------
# /api/apply — allow_delete flag (line 774)
# ---------------------------------------------------------------------------


def test_apply_with_allow_delete_flag(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """allow_delete=True appends --allow-delete to the apply CLI args (line 774)."""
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
            "allow_delete": True,
            "dry_run": True,
        },
    )
    assert res.status_code == 200
    assert "--allow-delete" in captured["args"]


# ---------------------------------------------------------------------------
# /api/report — sanitize_uids=True flag (line 827)
# ---------------------------------------------------------------------------


def test_report_sanitize_uids_true(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """sanitize_uids=True (the default) appends --sanitize-uids to the report args (line 827)."""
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
        "/api/report",
        json={"kind": "password-report", "provider": "commander", "sanitize_uids": True},
    )
    assert res.status_code == 200
    assert "--sanitize-uids" in captured["args"]


# ---------------------------------------------------------------------------
# _LazyApp.__call__ — ASGI dispatch (line 1007)
# ---------------------------------------------------------------------------


def test_lazy_app_asgi_dispatch(workspace: Path) -> None:
    """_LazyApp.__call__ forwards ASGI scope to the real app (line 1007)."""
    import asyncio

    import httpx

    srv.reset_app_cache()

    async def _check() -> int:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=srv.app),
            base_url="http://localhost",
        ) as ac:
            r = await ac.get("/api/health", headers={"host": "localhost"})
            return r.status_code

    assert asyncio.run(_check()) == 200


# ---------------------------------------------------------------------------
# _km_streaming_args_for — optional flags (lines 903, 905, 917, 928, 939, 945, 956)
# ---------------------------------------------------------------------------


def test_km_streaming_args_validate_online_and_emit_canonical(
    workspace: Path,
) -> None:
    """validate kind with online=True + emit_canonical=True → both flags in args (lines 903, 905)."""
    args = srv._km_streaming_args_for(
        "validate",
        {
            "manifest": "examples/fake.yaml",
            "provider": "mock",
            "online": True,
            "emit_canonical": True,
        },
    )
    assert "--online" in args
    assert "--emit-canonical" in args


def test_km_streaming_args_plan_allow_delete(workspace: Path) -> None:
    """plan kind with allow_delete=True → --allow-delete in args (line 917)."""
    args = srv._km_streaming_args_for(
        "plan",
        {"manifest": "examples/fake.yaml", "provider": "mock", "allow_delete": True},
    )
    assert "--allow-delete" in args


def test_km_streaming_args_diff_allow_delete(workspace: Path) -> None:
    """diff stream kind maps to plan --json (structured UI) + --allow-delete."""
    args = srv._km_streaming_args_for(
        "diff",
        {"manifest": "examples/fake.yaml", "provider": "mock", "allow_delete": True},
    )
    assert "plan" in args
    assert "--json" in args
    assert "--allow-delete" in args
    assert "diff" not in args


def test_km_streaming_args_apply_allow_delete(workspace: Path) -> None:
    """apply kind with allow_delete=True → --allow-delete in args (line 939)."""
    args = srv._km_streaming_args_for(
        "apply",
        {
            "manifest": "examples/fake.yaml",
            "provider": "mock",
            "allow_delete": True,
            "dry_run": True,
        },
    )
    assert "--allow-delete" in args


def test_km_streaming_args_apply_dry_run_fallback(workspace: Path) -> None:
    """apply kind without ack → --dry-run (not --auto-approve) in args (line 945)."""
    args = srv._km_streaming_args_for(
        "apply",
        {"manifest": "examples/fake.yaml", "provider": "mock", "dry_run": True},
    )
    assert "--dry-run" in args
    assert "--auto-approve" not in args


def test_km_streaming_args_import_with_ack(workspace: Path) -> None:
    """import kind with ack='I understand' + dry_run=False → --auto-approve (line 956)."""
    args = srv._km_streaming_args_for(
        "import",
        {
            "manifest": "examples/fake.yaml",
            "provider": "mock",
            "ack": "I understand",
            "dry_run": False,
        },
    )
    assert "--auto-approve" in args
    assert "--dry-run" not in args


def test_cli_execute_security_and_routing(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify that cli_execute blocks unauthorized binaries and routes properly."""
    import subprocess

    captured_cmd = []

    class FakeCompletedProcess:
        returncode = 0
        stdout = "fake stdout"
        stderr = "fake stderr"

    def fake_run(
        cmd,
        *,
        capture_output=True,
        text=True,
        timeout=120,
        cwd=None,
        env=None,
        check=False,
        **kwargs,
    ):
        nonlocal captured_cmd
        captured_cmd = cmd
        return FakeCompletedProcess()

    monkeypatch.setattr(subprocess, "run", fake_run)

    # 1. Unpermitted command (security violation)
    res = client.post(
        "/api/cli/execute",
        json={"command": "rm -rf /", "provider": "mock"},
    )
    assert res.status_code == 400
    assert "Security violation" in res.json()["detail"]

    # 2. keeper-manifest routing
    res = client.post(
        "/api/cli/execute",
        json={
            "command": "keeper-manifest --provider mock validate examples/fake.yaml",
            "provider": "mock",
        },
    )
    assert res.status_code == 200
    # keeper-manifest internally runs _run_keeper_manifest (which was mocked in some way, or uses real subprocess.run)
    # The return should carry structured CommandResult fields
    assert "exit_code" in res.json()
    assert captured_cmd[-2:] == ["validate", "examples/fake.yaml"]
    assert "--provider" in captured_cmd
    assert "mock" in captured_cmd

    # 3. keeper command routing with configured custom provider environment
    monkeypatch.setattr(
        srv,
        "_PROVIDERS_CONFIG",
        {"mock": {}, "commander": {}, "service": {}, "commander-msp": {}},
    )
    monkeypatch.setattr(srv, "_ALLOWED_PROVIDERS", frozenset(srv._PROVIDERS_CONFIG))
    res = client.post(
        "/api/cli/execute",
        json={"command": "keeper whoami", "provider": "commander-msp"},
    )
    assert res.status_code == 200
    assert res.json()["exit_code"] == 0
    assert res.json()["stdout"] == "fake stdout"
    assert "keeper" in captured_cmd[0]
    assert captured_cmd[1] == "whoami"


# ---------------------------------------------------------------------------
# Ops routes + Interactive CLI mutate gate (WebUI enhancement pack)
# ---------------------------------------------------------------------------


def test_families_endpoint(client: TestClient) -> None:
    res = client.get("/api/families")
    assert res.status_code == 200
    payload = res.json()
    assert payload["ok"] is True
    assert payload["count"] >= 1
    assert any(row["family"].endswith(".v1") for row in payload["families"])


def test_blast_radius_endpoint(client: TestClient, workspace: Path) -> None:
    manifest = workspace / "examples" / "blast.yaml"
    manifest.write_text(
        "schema: keeper-vault.v1\n"
        "name: blast\n"
        "records:\n"
        "  - uid_ref: rec-a\n"
        "    title: A\n"
        "  - uid_ref: rec-b\n"
        "    title: B\n"
        "    dependencies: [rec-a]\n"
        "grants: []\n"
        "principals: []\n",
        encoding="utf-8",
    )
    res = client.post(
        "/api/blast-radius",
        json={"manifest": "examples/blast.yaml", "record_uid": "rec-a"},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["ok"] is True
    assert body["result"]["record_uid"] == "rec-a"
    assert any(r.get("uid_ref") == "rec-b" for r in body["result"].get("downstream_records", []))


def test_graph_endpoint_uses_plan_json(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(args, *, parse_json=False, cwd=None, timeout=120):  # noqa: ANN001, ARG001
        assert "plan" in args and "--json" in args
        return srv.CommandResult(
            command=["keeper-manifest", *args],
            exit_code=2,
            stdout="",
            stderr="",
            data={
                "summary": {"create": 1},
                "changes": [
                    {
                        "kind": "create",
                        "uid_ref": "gw-1",
                        "resource_type": "gateway",
                        "title": "gw",
                        "after": {"config_uid_ref": "cfg-1"},
                    }
                ],
                "order": ["cfg-1", "gw-1"],
            },
            duration_ms=1,
        )

    monkeypatch.setattr(srv, "_run_keeper_manifest", fake_run)
    res = client.post(
        "/api/graph",
        json={"manifest": "examples/fake.yaml", "provider": "mock"},
    )
    assert res.status_code == 200
    payload = res.json()
    assert payload["ok"] is True
    assert any(n["uid_ref"] == "gw-1" for n in payload["nodes"])
    assert any(e["source"] == "gw-1" and e["target"] == "cfg-1" for e in payload["edges"])


def test_cli_blocks_apply_subcommand(client: TestClient) -> None:
    res = client.post(
        "/api/cli/execute",
        json={"command": "keeper-manifest apply examples/fake.yaml", "provider": "mock"},
    )
    assert res.status_code == 400
    assert (
        "mutating" in res.json()["detail"].lower()
        or "not permitted" in res.json()["detail"].lower()
    )


def test_discover_endpoint_argv(
    client: TestClient, workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (workspace / "pam.json").write_text('{"records": []}', encoding="utf-8")
    captured: dict[str, list[str]] = {}

    def fake_run(args, *, parse_json=False, cwd=None, timeout=120):  # noqa: ANN001, ARG001
        captured["args"] = list(args)
        out = workspace / "out.yaml"
        out.write_text("schema: pam-environment.v1\nname: discovered\n", encoding="utf-8")
        return srv.CommandResult(
            command=["keeper-manifest", *args],
            exit_code=0,
            stdout="ok",
            stderr="",
            data=None,
            duration_ms=1,
        )

    monkeypatch.setattr(srv, "_run_keeper_manifest", fake_run)
    res = client.post(
        "/api/discover",
        json={
            "input_path": "pam.json",
            "output_path": "out.yaml",
            "provider": "mock",
            "name": "discovered",
        },
    )
    assert res.status_code == 200
    assert "discover" in captured["args"]
    assert "--input" in captured["args"]
    assert "-o" in captured["args"]
    assert res.json()["data"]["output_path"] == "out.yaml"


# ---------------------------------------------------------------------------
# P2 — capability dashboard, vault-spec, in-process CLI
# ---------------------------------------------------------------------------


def test_capability_dashboard(client: TestClient) -> None:
    res = client.get("/api/capability-dashboard")
    assert res.status_code == 200
    payload = res.json()
    assert payload["ok"] is True
    assert payload["count"] >= 1
    assert "summary" in payload
    row = payload["families"][0]
    assert "family" in row
    assert "live_proof" in row or "schema_status" in row


def test_vault_spec_list_and_inspect(client: TestClient, workspace: Path) -> None:
    dest = workspace / "examples" / "specs.yaml"
    dest.write_text(
        "schema: keeper-manifest-spec.v1\n"
        "name: demo-specs\n"
        "specs:\n"
        "  - uid_ref: spec.one\n"
        "    title: One\n"
        "    family: ai-token.v1\n"
        "    source_path: examples/synced/one.yaml\n"
        "    manifest_yaml: |\n"
        "      schema: ai-token.v1\n"
        "      name: one\n",
        encoding="utf-8",
    )
    listed = client.get("/api/vault-spec/list")
    assert listed.status_code == 200
    files = listed.json()["files"]
    assert any(f["path"] == "examples/specs.yaml" for f in files)
    inspected = client.get("/api/vault-spec/inspect", params={"path": "examples/specs.yaml"})
    assert inspected.status_code == 200
    body = inspected.json()
    assert body["name"] == "demo-specs"
    assert body["specs"][0]["uid_ref"] == "spec.one"


def test_vault_spec_pull_argv(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, list[str]] = {}

    def fake_run(args, *, parse_json=False, cwd=None, timeout=120):  # noqa: ANN001, ARG001
        captured["args"] = list(args)
        return srv.CommandResult(
            command=["keeper-manifest", *args],
            exit_code=0,
            stdout="{}",
            stderr="",
            data={"ok": True},
            duration_ms=1,
        )

    monkeypatch.setattr(srv, "_run_keeper_manifest", fake_run)
    res = client.post(
        "/api/vault-spec/pull",
        json={"manifest": "examples/fake.yaml", "provider": "mock", "no_write": True},
    )
    assert res.status_code == 200
    assert "pull" in captured["args"]
    assert "--json" in captured["args"]
    assert "--no-write" in captured["args"]


def test_inprocess_plan_mock(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, workspace: Path
) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_INPROCESS", "1")
    # Ensure health reports the flag.
    health = client.get("/api/health").json()
    assert health.get("inprocess") is True
    res = client.post(
        "/api/validate",
        json={"manifest": "examples/fake.yaml", "provider": "mock"},
    )
    assert res.status_code == 200
    assert res.json()["command"][0] == "keeper-manifest-inprocess"


@pytest.mark.parametrize(
    "command",
    [
        "keeper-manifest apply examples/fake.yaml",
        "keeper-manifest import examples/fake.yaml",
        "keeper-manifest run examples/fake.yaml",
    ],
)
def test_cli_blocks_mutating_subcommands(client: TestClient, command: str) -> None:
    res = client.post(
        "/api/cli/execute",
        json={"command": command, "provider": "mock"},
    )
    assert res.status_code == 400
    detail = res.json()["detail"].lower()
    assert "mutating" in detail or "not permitted" in detail


def test_history_endpoint_argv(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, list[str]] = {}

    def fake_run(args, *, parse_json=False, cwd=None, timeout=120):  # noqa: ANN001, ARG001
        captured["args"] = list(args)
        return srv.CommandResult(
            command=["keeper-manifest", *args],
            exit_code=0,
            stdout="[]",
            stderr="",
            data=None,
            duration_ms=1,
        )

    monkeypatch.setattr(srv, "_run_keeper_manifest", fake_run)
    res = client.get("/api/history", params={"days": 7, "manifest": "examples/fake.yaml"})
    assert res.status_code == 200
    assert captured["args"][:3] == ["history", "--json", "--days"]
    assert captured["args"][3] == "7"
    assert "--manifest" in captured["args"]


def test_export_endpoint_argv(
    client: TestClient, workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    inp = workspace / "in.json"
    inp.write_text("{}", encoding="utf-8")
    captured: dict[str, list[str]] = {}

    def fake_run(args, *, parse_json=False, cwd=None, timeout=120):  # noqa: ANN001, ARG001
        captured["args"] = list(args)
        out = workspace / "exported.yaml"
        out.write_text("schema: pam-environment.v1\nname: exported\n", encoding="utf-8")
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
        "/api/export",
        json={
            "commander_json": "in.json",
            "output_path": "exported.yaml",
            "name": "exported",
            "split_sealed": True,
        },
    )
    assert res.status_code == 200
    assert captured["args"][0] == "export"
    assert "--name" in captured["args"]
    assert "--split-sealed" in captured["args"]
    assert res.json()["data"]["output_path"] == "exported.yaml"


def test_adopt_endpoint_always_dry_run(
    client: TestClient, workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_dir = workspace / "adopt-run"
    run_dir.mkdir()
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
        "/api/adopt",
        json={"run_dir": "adopt-run", "provider": "mock"},
    )
    assert res.status_code == 200
    assert "adopt" in captured["args"]
    assert "--dry-run" in captured["args"]
    assert "--provider" in captured["args"]


def test_migrate_apply_defaults_to_dry_run(
    client: TestClient, workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    plan_dir = workspace / "mig-plan"
    plan_dir.mkdir()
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
    res = client.post("/api/migrate/apply", json={"plan_dir": "mig-plan"})
    assert res.status_code == 200
    assert "--dry-run" in captured["args"]
    assert "--no-dry-run" not in captured["args"]


def test_migrate_apply_live_requires_ack(
    client: TestClient, workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    plan_dir = workspace / "mig-plan-live"
    plan_dir.mkdir()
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
    # dry_run=false without ack → still dry-run
    res = client.post(
        "/api/migrate/apply",
        json={"plan_dir": "mig-plan-live", "dry_run": False},
    )
    assert res.status_code == 200
    assert "--dry-run" in captured["args"]
    # with ack → --no-dry-run
    res = client.post(
        "/api/migrate/apply",
        json={
            "plan_dir": "mig-plan-live",
            "dry_run": False,
            "ack": "I understand",
        },
    )
    assert res.status_code == 200
    assert "--no-dry-run" in captured["args"]
    assert "--dry-run" not in captured["args"]


def test_capability_matrix_endpoint(client: TestClient) -> None:
    res = client.get("/api/capability-matrix")
    assert res.status_code == 200
    payload = res.json()
    assert payload["ok"] is True
    assert payload["markdown"]
    assert "CAPABILITY_STATUS" in payload["path"] or "capabilities" in payload["path"]


def test_run_requires_token_when_writes_enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    from keeper_manifest_webui import server as srv

    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_ENABLE_WRITES", "1")
    monkeypatch.delenv("KEEPER_MANIFEST_WEBUI_TOKEN", raising=False)
    with pytest.raises(SystemExit, match="ENABLE_WRITES"):
        srv.run(host="127.0.0.1", port=8765)
