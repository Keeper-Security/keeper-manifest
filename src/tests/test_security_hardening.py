"""Security hardening regression tests.

Covers the URL-scheme allowlists, default-bind hardening, and other
guards added in response to the OX Security MCP-stdio disclosure
(VentureBeat, 2026-05-01) and the Keeper Manifest threat model in
``docs/security/threat-model.md``.

The Keeper Manifest MCP server itself does **not** execute arbitrary OS commands -
it dispatches to typed Python tool handlers - so the OX-flagged
"STDIO transport executes any OS command" class of bug does not apply
to it. These tests pin the adjacent guards we added on URL inputs,
default network binds, and YAML loading so they cannot regress.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from keeper_manifest.core.boundaries.net import require_safe_url

REPO_ROOT = Path(__file__).resolve().parents[2]


# ---------------------------------------------------------------------------
# 1. Service-mode REST client must reject non-http(s) base URLs.
# ---------------------------------------------------------------------------


def test_service_client_rejects_file_scheme() -> None:
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.providers.service_client import CommanderServiceClient

    with pytest.raises(CapabilityError) as exc:
        CommanderServiceClient(base_url="file:///etc/passwd", api_key="x")
    assert "scheme" in str(exc.value).lower()


def test_service_client_rejects_gopher_scheme() -> None:
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.providers.service_client import CommanderServiceClient

    with pytest.raises(CapabilityError):
        CommanderServiceClient(base_url="gopher://example.com:70/", api_key="x")


def test_service_client_rejects_ftp_scheme() -> None:
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.providers.service_client import CommanderServiceClient

    with pytest.raises(CapabilityError):
        CommanderServiceClient(base_url="ftp://internal/", api_key="x")


def test_service_client_rejects_empty_url() -> None:
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.providers.service_client import CommanderServiceClient

    with pytest.raises(CapabilityError):
        CommanderServiceClient(base_url="", api_key="x")


def test_service_client_rejects_url_without_host() -> None:
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.providers.service_client import CommanderServiceClient

    with pytest.raises(CapabilityError):
        CommanderServiceClient(base_url="http://", api_key="x")


def test_service_client_accepts_http() -> None:
    from keeper_manifest.providers.service_client import CommanderServiceClient

    client = CommanderServiceClient(base_url="http://localhost:4020", api_key="x")
    assert client.base_url == "http://localhost:4020"


def test_service_client_accepts_https(monkeypatch: pytest.MonkeyPatch) -> None:
    from keeper_manifest.providers.service_client import CommanderServiceClient

    monkeypatch.setattr(
        "socket.getaddrinfo",
        lambda host, port, *a, **kw: [(2, 1, 6, "", ("93.184.216.34", 443))],
    )
    client = CommanderServiceClient(base_url="https://commander.example.com/", api_key="x")
    assert client.base_url == "https://commander.example.com"


def test_require_safe_url_rejects_dns_rebinding_to_imds(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo(
        host: str, port: object, *args: object, **kwargs: object
    ) -> list[tuple[object, object, object, object, tuple[str, int]]]:
        assert host == "metadata-proxy.internal"
        return [(0, 0, 0, "", ("169.254.169.254", 0))]

    monkeypatch.setattr("socket.getaddrinfo", fake_getaddrinfo)

    with pytest.raises(ValueError, match="resolves to a link-local/IMDS address"):
        require_safe_url("https://metadata-proxy.internal/v1/secret", context="test")


# ---------------------------------------------------------------------------
# 2. Ticket gate must reject non-http(s) JIRA_BASE_URL / SNOW_INSTANCE.
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# 3. ESO bridge defaults to loopback bind
# ---------------------------------------------------------------------------


def test_eso_bridge_defaults_to_loopback_bind(monkeypatch: pytest.MonkeyPatch) -> None:
    from keeper_manifest.integrations import eso_bridge

    bound: dict[str, object] = {}

    class FakeServer:
        def __init__(self, addr: tuple[str, int], handler: object) -> None:
            bound["addr"] = addr

        def serve_forever(self) -> None:
            return None

    monkeypatch.setenv("ESO_BRIDGE_TOKEN", "t" * 32)
    monkeypatch.delenv("ESO_BRIDGE_HOST", raising=False)
    monkeypatch.delenv("ESO_BRIDGE_ALLOW_NONLOOPBACK", raising=False)
    monkeypatch.setattr(eso_bridge, "HTTPServer", FakeServer)

    eso_bridge.run_bridge(port=18080)
    assert bound["addr"] == ("127.0.0.1", 18080)


def test_eso_bridge_rejects_non_loopback_without_opt_in(monkeypatch: pytest.MonkeyPatch) -> None:
    from keeper_manifest.integrations import eso_bridge

    monkeypatch.setenv("ESO_BRIDGE_TOKEN", "t" * 32)
    monkeypatch.setenv("ESO_BRIDGE_HOST", "0.0.0.0")
    monkeypatch.delenv("ESO_BRIDGE_ALLOW_NONLOOPBACK", raising=False)

    with pytest.raises(RuntimeError, match="non-loopback"):
        eso_bridge.run_bridge(port=18080)


def test_eso_bridge_allows_non_loopback_with_opt_in(monkeypatch: pytest.MonkeyPatch) -> None:
    from keeper_manifest.integrations import eso_bridge

    bound: dict[str, object] = {}

    class FakeServer:
        def __init__(self, addr: tuple[str, int], handler: object) -> None:
            bound["addr"] = addr

        def serve_forever(self) -> None:
            return None

    monkeypatch.setenv("ESO_BRIDGE_TOKEN", "t" * 32)
    monkeypatch.setenv("ESO_BRIDGE_HOST", "0.0.0.0")
    monkeypatch.setenv("ESO_BRIDGE_ALLOW_NONLOOPBACK", "1")
    monkeypatch.setattr(eso_bridge, "HTTPServer", FakeServer)

    eso_bridge.run_bridge(port=18080)
    assert bound["addr"] == ("0.0.0.0", 18080)


def test_eso_bridge_rejects_short_or_missing_token(monkeypatch: pytest.MonkeyPatch) -> None:
    from keeper_manifest.integrations import eso_bridge

    monkeypatch.setenv("ESO_BRIDGE_TOKEN", "short-token")
    with pytest.raises(RuntimeError, match="at least"):
        eso_bridge.run_bridge(port=18080)


# ---------------------------------------------------------------------------
# 4. Repository-wide invariants from the threat model.
# ---------------------------------------------------------------------------


def _scan(predicate: str, ignore: tuple[str, ...] = ()) -> list[str]:
    """Scan keeper_manifest/ for any line containing ``predicate``."""
    hits: list[str] = []
    for path in (REPO_ROOT / "src" / "keeper_manifest").rglob("*.py"):
        if "__pycache__" in path.parts:
            continue
        text = path.read_text(encoding="utf-8")
        for lineno, line in enumerate(text.splitlines(), start=1):
            if predicate in line and not any(token in line for token in ignore):
                hits.append(f"{path.relative_to(REPO_ROOT)}:{lineno}: {line.strip()}")
    return hits


def test_no_shell_true_subprocess_in_keeper_manifest() -> None:
    """``shell=True`` is a known argv-injection foot-gun. Forbid it.

    The OX disclosure landed because MCP STDIO servers shelled out via
    ``shell=True`` and trusted caller-supplied strings. Keeper Manifest never builds
    a shell command from a string; this test pins that invariant.
    """
    hits = _scan("shell=True")
    assert not hits, (
        "subprocess(..., shell=True) is forbidden in keeper_manifest; offenders:\n"
        + "\n".join(hits)
    )


def test_no_unsafe_yaml_loaders_in_keeper_manifest() -> None:
    """Only ``yaml.safe_load`` / ``safe_dump`` / ``safe_dump_all`` allowed.

    PyYAML's ``yaml.load`` without a SafeLoader instantiates arbitrary
    Python objects from YAML - equivalent to ``pickle.loads``. Keeper Manifest must
    never accept that risk on manifest input.
    """
    forbidden = ("yaml.load(", "yaml.full_load(", "yaml.unsafe_load(")
    offenders: list[str] = []
    for token in forbidden:
        offenders.extend(_scan(token))
    assert not offenders, "Use yaml.safe_load instead. Offenders:\n" + "\n".join(offenders)


def test_no_eval_or_exec_in_keeper_manifest() -> None:
    """``eval`` / ``exec`` / ``pickle.loads`` are forbidden in product code."""
    offenders: list[str] = []
    offenders.extend(_scan("eval(", ignore=("# noqa", "render_keeper_manifest_env_eval(")))
    offenders.extend(_scan("exec(", ignore=("# noqa", "# safe", "executemany", "executable")))
    offenders.extend(_scan("pickle.loads", ignore=("# noqa",)))
    offenders.extend(_scan("marshal.loads", ignore=("# noqa",)))
    # Filter accidental hits in Python keywords used as identifiers.
    offenders = [
        h
        for h in offenders
        if not any(skip in h for skip in (".execute(", "execute_command", "execute_request"))
    ]
    assert not offenders, "eval/exec/pickle/marshal load forbidden in product code:\n" + "\n".join(
        offenders
    )


def test_redact_module_strips_keeper_password_env() -> None:
    """The redaction module must mask KEEPER_PASSWORD= in any captured text."""
    from keeper_manifest.core.redact import redact

    leaky = "running with KEEPER_PASSWORD=hunter2 set"
    redacted = redact(leaky)
    assert "hunter2" not in redacted
    assert "KEEPER_PASSWORD" in redacted


def test_redact_module_strips_bearer_tokens() -> None:
    from keeper_manifest.core.redact import redact

    leaky = "Authorization: Bearer abcdef0123456789ZZZZZZZZ"
    redacted = redact(leaky)
    assert "abcdef0123456789ZZZZZZZZ" not in redacted


def test_redact_module_strips_jwt() -> None:
    from keeper_manifest.core.redact import redact

    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhYmMifQ.signaturepart"
    redacted = redact(f"token={jwt}")
    assert jwt not in redacted


# ---------------------------------------------------------------------------
# 5. SECURITY.md must exist and call out the MCP threat model.
# ---------------------------------------------------------------------------


def test_security_doc_exists_and_addresses_mcp_stdio() -> None:
    """Pin that SECURITY.md exists and addresses the MCP-STDIO threat model."""
    audit_path = REPO_ROOT / "SECURITY.md"
    if not audit_path.exists():
        pytest.skip("SECURITY.md not present in this build")
    audit = audit_path.read_text(encoding="utf-8")
    assert len(audit) > 500, "SECURITY.md too thin to be a real security policy"
    must_mention = (
        "MCP",
        "redact",
    )
    missing = [m for m in must_mention if m.lower() not in audit.lower()]
    assert not missing, f"SECURITY.md is missing key topics: {missing}"


# ---------------------------------------------------------------------------
# 6. Outbound HTTP / Webhook Hardening (F10)
# ---------------------------------------------------------------------------


def test_validate_outbound_url_enforces_scheme_localhost_private_and_imds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.core.boundaries.net import validate_outbound_url

    def fake_getaddrinfo(
        host: str, port: object, *args: object, **kwargs: object
    ) -> list[tuple[object, object, object, object, tuple[str, int]]]:
        mapping = {
            "public.example.com": "93.184.216.34",
            "internal.corp": "10.20.30.40",
            "rebind-imds.evil": "169.254.169.254",
        }
        ip = mapping.get(host, "93.184.216.34")
        return [(0, 0, 0, "", (ip, 0))]

    monkeypatch.setattr("socket.getaddrinfo", fake_getaddrinfo)

    # Reject non-http(s) and malformed URLs
    for bad in ("", "ftp://public.example.com/a", "file:///etc/passwd", "https://"):
        with pytest.raises(ValueError):
            validate_outbound_url(bad)

    # HTTP blocked by default, allowed with allow_http=True
    with pytest.raises(ValueError, match="https://"):
        validate_outbound_url("http://public.example.com/hook")
    parsed_http = validate_outbound_url("http://public.example.com/hook", allow_http=True)
    assert parsed_http.scheme == "http"

    # Localhost blocked by default, allowed with allow_localhost=True
    with pytest.raises(ValueError, match="localhost"):
        validate_outbound_url("https://localhost:8443/hook")
    with pytest.raises(ValueError, match="loopback"):
        validate_outbound_url("https://127.0.0.1:8443/hook")
    parsed_local = validate_outbound_url(
        "http://localhost:8080/hook", allow_http=True, allow_localhost=True
    )
    assert parsed_local.hostname == "localhost"

    # Private targets blocked by default, allowed with allow_private_targets=True
    with pytest.raises(ValueError):
        validate_outbound_url("https://10.0.0.1/hook")
    with pytest.raises(ValueError):
        validate_outbound_url("https://internal.corp/hook")
    parsed_priv = validate_outbound_url("https://10.0.0.1/hook", allow_private_targets=True)
    assert parsed_priv.hostname == "10.0.0.1"
    parsed_priv_dns = validate_outbound_url(
        "https://internal.corp/hook", allow_private_targets=True
    )
    assert parsed_priv_dns.hostname == "internal.corp"

    # IMDS literals and DNS rebinding to IMDS are ALWAYS rejected even with all flags True
    for imds_url in (
        "http://169.254.169.254/latest/meta-data/",
        "https://[::ffff:169.254.169.254]/latest/meta-data/",
        "https://[::ffff:100.100.100.200]/latest/meta-data/",
        "https://[fd00:ec2::254]/latest/meta-data/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://100.100.100.200/latest/meta-data/",
        "https://rebind-imds.evil/latest",
    ):
        with pytest.raises(ValueError):
            validate_outbound_url(
                imds_url,
                allow_http=True,
                allow_localhost=True,
                allow_private_targets=True,
            )


def test_safe_urlopen_preserves_https_hostname_and_checks_private_targets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.core.boundaries import net as km_net

    monkeypatch.setattr(
        "socket.getaddrinfo",
        lambda host, port, *a, **kw: [(0, 0, 0, "", ("93.184.216.34", 443))],
    )

    captured_targets: list[tuple[str, str, int]] = []

    class DummyConn:
        def __init__(self, target: km_net.ResolvedTarget) -> None:
            self._target = target

        def request(self, *_a: object, **_kw: object) -> None:
            captured_targets.append((self._target.scheme, self._target.host, self._target.port))

        def getresponse(self) -> object:
            class _Resp:
                status = 200
                reason = "OK"
                headers = {}

                def read(self, *_a: object) -> bytes:
                    return b"ok"

                def close(self) -> None:
                    pass

            return _Resp()

        def close(self) -> None:
            pass

    monkeypatch.setattr(km_net, "_open_pinned_connection", lambda target, **_kw: DummyConn(target))

    with km_net.safe_urlopen("https://hooks.example.com/v1/notify", timeout=5.0) as res:
        assert res.read() == b"ok"
    assert captured_targets == [("https", "hooks.example.com", 443)]

    with pytest.raises(ValueError):
        km_net.safe_urlopen("https://10.1.2.3/api", timeout=5.0, allow_private_targets=False)

    with km_net.safe_urlopen(
        "https://10.1.2.3/api", timeout=5.0, allow_private_targets=True
    ) as res_priv:
        assert res_priv.read() == b"ok"
    assert captured_targets[-1] == ("https", "10.1.2.3", 443)


def test_audit_logger_rejects_ssrf_and_unsafe_schemes(monkeypatch: pytest.MonkeyPatch) -> None:
    from keeper_manifest.cli._run.audit import AuditSinkError, write_audit_record

    called = False

    def forbidden_urlopen(*args: object, **kwargs: object) -> None:
        nonlocal called
        called = True

    monkeypatch.setattr("urllib.request.urlopen", forbidden_urlopen)
    monkeypatch.setattr(
        "keeper_manifest.core.boundaries.net._open_pinned_connection", forbidden_urlopen
    )

    for unsafe_target in (
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8080/audit",
        "http://10.0.0.1/audit",
        "ftp://example.com/audit",
    ):
        with pytest.raises(AuditSinkError):
            write_audit_record({"ts": "2026-01-01T00:00:00Z", "command": "run"}, sink=unsafe_target)
    assert called is False


def test_plan_output_webhook_blocks_private_and_imds_urls() -> None:
    from keeper_manifest.cli.plan_output import _validate_notify_webhook_url
    from keeper_manifest.core.errors import CapabilityError

    for bad_url in (
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1:8080/webhook",
        "https://192.168.1.10/webhook",
        "file:///etc/passwd",
    ):
        with pytest.raises(CapabilityError):
            _validate_notify_webhook_url(bad_url)


# ---------------------------------------------------------------------------
# 7. ESO & Secret Scanner Bridges + K8s ESO Provider (F11)
# ---------------------------------------------------------------------------


def test_eso_bridge_rejects_flag_injection_invalid_parts_and_control_chars(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import http.client
    import threading
    from http.server import HTTPServer

    from keeper_manifest.integrations import eso_bridge

    token = "s" * 32
    monkeypatch.setattr(eso_bridge._EsoBridgeHandler, "bridge_token", token)

    server = HTTPServer(("127.0.0.1", 0), eso_bridge._EsoBridgeHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        headers = {"Authorization": f"Bearer {token}"}
        for bad_path in (
            "/secrets/-flag-inject/password",
            "/secrets/rec1/-field-flag",
            "/secrets/rec1/field/extra",
            "/secrets/",
            "/secrets/rec1/",
            "/secrets/rec%00bad/password",
            "/secrets/rec%0abad/password",
            f"/secrets/{'a' * 257}/password",
        ):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", bad_path, headers=headers)
            resp = conn.getresponse()
            resp.read()
            conn.close()
            assert resp.status == 400, f"expected 400 for {bad_path}, got {resp.status}"
    finally:
        server.shutdown()
        server.server_close()


def test_secret_scanner_bridge_hardening(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import stat
    from unittest.mock import patch

    from keeper_manifest.integrations import secret_scanner_bridge

    manifest = tmp_path / "manifest.yaml"
    manifest.write_text(
        "schema: rotation-policy.v1\nname: demo\npolicies:\n"
        "  - name: db-rot\n    applies_to:\n      - pam_user_db\n    schedule: '0 0 * * *'\n",
        encoding="utf-8",
    )

    _, scoped_path = secret_scanner_bridge._scoped_rotation_manifest("pam_user_db", str(manifest))
    try:
        assert scoped_path is not None
        if os.name != "nt":
            mode = stat.S_IMODE(scoped_path.stat().st_mode)
            assert mode == 0o600
    finally:
        if scoped_path is not None:
            scoped_path.unlink(missing_ok=True)

    with patch("subprocess.run") as mock_run:
        res = secret_scanner_bridge.trigger_rotation("pam_user_db", str(manifest))
    mock_run.assert_not_called()
    assert res["triggered"] is False
    assert res["supported"] is False
    assert res["exit_code"] is None

    # Reject unsafe uid_ref values
    for bad_uid in ("", "   ", "-flag", "uid\x00bad", "uid\nbad", "u" * 257):
        res_bad = secret_scanner_bridge.trigger_rotation(bad_uid, str(manifest))
        assert res_bad["triggered"] is False
        assert "invalid uid_ref" in str(res_bad.get("error", ""))


def test_k8s_eso_provider_enforces_0600_on_temp_yaml(monkeypatch: pytest.MonkeyPatch) -> None:
    import json
    import stat
    from types import SimpleNamespace

    import yaml

    from keeper_manifest.core.models_k8s_eso import K8sEsoManifestV1
    from keeper_manifest.providers.k8s_eso_provider import K8sEsoProvider

    observed_modes: list[int] = []
    live_objects: dict[str, dict[str, object]] = {}

    def fake_run(cmd: list[str], **kwargs: object) -> SimpleNamespace:
        if "get" in cmd:
            if "clustersecretstore" in cmd:
                items = [v for v in live_objects.values() if v.get("kind") == "ClusterSecretStore"]
            else:
                items = [v for v in live_objects.values() if v.get("kind") == "ExternalSecret"]
            return SimpleNamespace(returncode=0, stdout=json.dumps({"items": items}), stderr="")
        if ("create" in cmd or "apply" in cmd) and "-f" in cmd:
            idx = cmd.index("-f") + 1
            tmp_file = Path(cmd[idx])
            observed_modes.append(stat.S_IMODE(tmp_file.stat().st_mode))
            doc = yaml.safe_load(tmp_file.read_text(encoding="utf-8"))
            if isinstance(doc, dict):
                meta = dict(doc.get("metadata") or {})
                meta.setdefault("uid", f"uid-{doc.get('kind')}-{meta.get('name')}")
                meta.setdefault("resourceVersion", "1")
                doc["metadata"] = meta
                live_objects[f"{doc.get('kind')}:{meta.get('name')}"] = doc
        return SimpleNamespace(returncode=0, stdout="applied", stderr="")

    monkeypatch.setattr(
        "keeper_manifest.providers.k8s_eso_provider.resolve_safe_keeper_executable",
        lambda _name: "kubectl",
    )
    monkeypatch.setattr(
        "keeper_manifest.providers.k8s_eso_provider.km_exec.UserCommandExec.resolve_and_audit",
        lambda argv, **_k: argv,
    )
    monkeypatch.setattr(
        "keeper_manifest.providers.k8s_eso_provider.km_exec.UserCommandExec.run",
        lambda argv, **kw: fake_run(argv, **kw),
    )
    monkeypatch.setattr("subprocess.run", fake_run)
    provider = K8sEsoProvider()
    manifest = K8sEsoManifestV1.model_validate(
        {
            "schema": "keeper-k8s-eso.v1",
            "eso_stores": [
                {
                    "name": "keeper-store",
                    "ks_uid": "UID_STORE",
                    "namespace": "default",
                    "allowed_namespaces": ["default"],
                }
            ],
            "external_secrets": [
                {
                    "name": "app-sec",
                    "store_ref": "keeper-store",
                    "target_k8s_secret": "app-secret",
                    "data": [{"keeper_uid_ref": "ESO_TestRecUid0000000Q", "remote_key": "pw"}],
                }
            ],
        }
    )
    plan = K8sEsoProvider.offline_plan(manifest)
    outcomes = provider.apply(plan, dry_run=False)
    assert len(outcomes) >= 1
    if os.name != "nt":
        assert observed_modes == [0o600, 0o600]


# ---------------------------------------------------------------------------
# 8. Credential & State File Permissions 0o600 / 0o700 (F12)
# ---------------------------------------------------------------------------


def test_export_split_sealed_enforces_0600_on_seed_file(tmp_path: Path) -> None:
    import json
    import stat

    from click.testing import CliRunner

    from keeper_manifest.cli.main import cli

    src_json = tmp_path / "export.json"
    src_json.write_text(
        json.dumps(
            {
                "records": [
                    {
                        "uid": "rec1",
                        "title": "DB User",
                        "type": "pamUser",
                        "fields": [{"type": "password", "value": ["s3cr3t!"]}],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    out_yaml = tmp_path / "safe.yaml"
    runner = CliRunner()
    res = runner.invoke(cli, ["export", str(src_json), "-o", str(out_yaml), "--split-sealed"])
    assert res.exit_code == 0, res.output
    seed_file = tmp_path / "safe-seed.yaml"
    assert seed_file.exists()
    if os.name != "nt":
        assert stat.S_IMODE(seed_file.stat().st_mode) == 0o600


def test_checkpoint_save_enforces_0600(tmp_path: Path) -> None:
    import stat

    from keeper_manifest.core.checkpoint import ApplyCheckpoint

    manifest_file = tmp_path / "manifest.yaml"
    cp = ApplyCheckpoint.load_or_create(str(manifest_file), "hash123")
    cp.mark_applied("rec_1", "create")
    cp_path = Path(str(manifest_file) + ".keeper-manifest-checkpoint")
    assert cp_path.exists()
    if os.name != "nt":
        assert stat.S_IMODE(cp_path.stat().st_mode) == 0o600


def test_commander_library_provider_enforces_0700_dir_and_0600_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import stat
    from types import SimpleNamespace

    from keeper_manifest.providers import commander_library_provider as clp

    observed: dict[str, int] = {}

    class FakeImportCmd:
        def execute(self, params: object, **kwargs: object) -> dict[str, object]:
            fpath = Path(str(kwargs["file_name"]))
            observed["file_mode"] = stat.S_IMODE(fpath.stat().st_mode)
            observed["dir_mode"] = stat.S_IMODE(fpath.parent.stat().st_mode)
            return {"status": "ok"}

    monkeypatch.setattr(clp, "to_pam_import_json", lambda src: {"records": []})
    monkeypatch.setattr(clp, "pam_project_import_command_class", lambda: FakeImportCmd)

    adapter = clp._CommanderSdkAdapter(config_file=None, timeout=10)
    monkeypatch.setattr(adapter, "_params_or_login", lambda: object())
    adapter._apply_pam_project(
        SimpleNamespace(manifest_name="demo", changes=[]),
        {"schema": "keeper-pam.v1"},
        dry_run=True,
        has_existing=False,
    )
    if os.name != "nt":
        assert observed["file_mode"] == 0o600
        assert observed["dir_mode"] == 0o700


def test_resolve_credential_refs_in_memory_writes_no_tmpfile(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import tempfile

    import keeper_manifest.cli.main as cli_main
    from keeper_manifest.cli._credentials import resolve_credential_refs_in_memory

    def forbidden(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("credential resolution must stay strictly in memory")

    monkeypatch.setattr(tempfile, "mkstemp", forbidden)
    monkeypatch.setattr(tempfile, "mkdtemp", forbidden)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    monkeypatch.setenv("KM_TEST_CRED_SECRET", "top-secret-value")
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text(
        "schema: pam-environment.v1\nname: demo\nresources:\n"
        "  - uid_ref: u1\n    type: pamUser\n    password_env_ref: KM_TEST_CRED_SECRET\n",
        encoding="utf-8",
    )
    resolved = resolve_credential_refs_in_memory(cli_main, manifest)
    assert resolved is not None
    assert resolved["resources"][0]["password"] == "top-secret-value"  # pragma: allowlist secret
    assert not list(tmp_path.glob(".km-resolved-*"))


# ---------------------------------------------------------------------------
# 9. MCP Server Input Validation (F13)
# ---------------------------------------------------------------------------


def test_mcp_paths_and_tools_reject_unsafe_inputs(monkeypatch: pytest.MonkeyPatch) -> None:
    import sys

    for mod_name in [
        name
        for name in list(sys.modules)
        if name == "keepercommander" or name.startswith("keepercommander.")
    ]:
        monkeypatch.delitem(sys.modules, mod_name, raising=False)

    mcp_root = str(REPO_ROOT / "src" / "keeper-manifest-mcp-server")
    if mcp_root not in sys.path:
        sys.path.insert(0, mcp_root)

    from keeper_manifest_mcp_server.paths import resolve_safe_manifest_path
    from keeper_manifest_mcp_server.providers_gate import _provider_error
    from keeper_manifest_mcp_server.tools.blast_radius import blast_radius
    from keeper_manifest_mcp_server.tools.km_describe_family import km_describe_family
    from keeper_manifest_mcp_server.tools.km_plan import km_plan
    from keeper_manifest_mcp_server.tools.manifest_inspect import (
        inspect_record,
        list_principals,
        list_records,
    )
    from keeper_manifest_mcp_server.tools.plan_propose import (
        propose_offboard,
        propose_revoke,
        propose_rotation,
    )

    for bad_path in (None, 123, "", "   ", "bad\x00.yaml", "bad\n.yaml", "a" * 4097 + ".yaml"):
        with pytest.raises(ValueError, match="invalid manifest path"):
            resolve_safe_manifest_path(bad_path)  # type: ignore[arg-type]

    for bad_provider in ("", "   ", 123, True, "mock\x00", "mock\n", "p" * 257):
        err = _provider_error(bad_provider)
        assert err is not None
        assert err.get("redacted") is True
        assert "error" in err

    plan_err = km_plan("sample.yaml", provider="")
    assert plan_err.get("redacted") is True
    assert "error" in plan_err

    for bad_str in ("", "   ", "bad\x00uid", "bad\nuid", "x" * 257):
        for res in (
            inspect_record(bad_str),
            blast_radius(bad_str),
            propose_rotation(bad_str, "valid reason"),
            propose_rotation("rec.db.prod", bad_str),
            propose_revoke(bad_str, "valid reason"),
            propose_revoke("p.alice", bad_str),
            propose_offboard(bad_str),
            km_describe_family(bad_str),
            list_records(scope=bad_str),
            list_records(kind=bad_str),
            list_principals(kind=bad_str),
            list_principals(scope=bad_str),
        ):
            assert "error" in res
            assert res.get("redacted") is True

    # Boolean limit/offset must be rejected (bool is a subclass of int in Python)
    for bool_res in (
        list_records(limit=True),
        list_records(offset=False),
        list_principals(limit=True),
        list_principals(offset=False),
    ):
        assert "error" in bool_res
        assert bool_res.get("redacted") is True
