"""Regression tests for security sweep fixes (extra-core wave)."""

from __future__ import annotations

import io
import json
import os
import stat
import types
from pathlib import Path
from typing import Any
from unittest.mock import patch

import click
import pytest
from click.testing import CliRunner

# ---------------------------------------------------------------------------
# #1 High: core/redact.py bypasses
# ---------------------------------------------------------------------------


def test_redact_does_not_skip_arbitrary_triple_star_substrings() -> None:
    from keeper_manifest.core.redact import redact

    assert redact("password=***s3cr3tPr0d") == "password=***"
    assert redact('secret="my***secret"') == 'secret="***"'  # pragma: allowlist secret
    assert redact("token=abc***def123") == "token=***"
    # Exact sentinels and partial base32 otpauth masks are preserved.
    assert redact("token=***") == "token=***"
    assert (
        redact("otpauth://totp/Account?secret=JB***XP&issuer=Foo")
        == "otpauth://totp/Account?secret=JB***XP&issuer=Foo"
    )


def test_redact_handles_json_escaped_quotes() -> None:
    from keeper_manifest.core.redact import redact

    assert redact('\\"password\\":\\"hunter2secret\\"') == '\\"password\\":\\"***\\"'
    assert redact('\\"secret\\":\\"my***secret\\"') == '\\"secret\\":\\"***\\"'
    assert redact('\\"cookie\\":\\"sid=supersecret\\"') == '\\"cookie\\":\\"***\\"'


def test_redact_masks_auth_and_cookie_keys_and_govslack_webhooks() -> None:
    from keeper_manifest.core.redact import REDACTED, redact

    data = {
        "authorization": "raw-secret-token-xyz",  # pragma: allowlist secret
        "cookie": "session=abc123def456",
        "set-cookie": "jwt=secret",
        "set_cookie": "sid=topsecret",
        "safe": "hello",
    }
    out = redact(data)
    assert out["authorization"] == REDACTED
    assert out["cookie"] == REDACTED
    assert out["set-cookie"] == REDACTED
    assert out["set_cookie"] == REDACTED
    assert out["safe"] == "hello"

    # Bearer header string format remains preserved.
    assert redact("Authorization: Bearer eyJ.X.Y") == "Authorization: Bearer eyJ***"

    assert (
        redact("https://hooks.slack-gov.com/services/T000/B000/XXXX")
        == "https://hooks.slack-gov.com/services/***"
    )
    assert (
        redact("https://hooks.govslack.com/services/T000/B000/XXXX")
        == "https://hooks.govslack.com/services/***"
    )


# ---------------------------------------------------------------------------
# #2 High: core/spiffe_runtime.py trust_domain, pinned safe_urlopen, URL scrub
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_domain",
    ["acme.com/../../evil", "acme.com?foo=bar", "acme.com#frag", "..", "acme com", ""],
)
def test_spiffe_runtime_rejects_unsafe_trust_domain(bad_domain: str) -> None:
    from keeper_manifest.core.spiffe_runtime import SpiffeRuntime, SpiffeRuntimeError

    runtime = SpiffeRuntime(jwks_url="http://127.0.0.1:8081", trust_domain=bad_domain)
    with pytest.raises(SpiffeRuntimeError, match="invalid SPIFFE trust domain"):
        runtime._fetch_jwks()


def test_spiffe_runtime_uses_safe_urlopen_and_scrubs_error_urls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.core import spiffe_runtime

    userinfo_rt = spiffe_runtime.SpiffeRuntime(
        jwks_url="https://user:supersecret@127.0.0.1:8443/spire?token=leakme",  # pragma: allowlist secret
        trust_domain="acme.com",
    )
    with pytest.raises(spiffe_runtime.SpiffeRuntimeError, match="userinfo"):
        userinfo_rt._fetch_jwks()

    runtime = spiffe_runtime.SpiffeRuntime(
        jwks_url="https://127.0.0.1:8443/spire?token=leakme",
        trust_domain="acme.com",
    )

    class _Resp:
        def __init__(self, body: bytes) -> None:
            self._buf = io.BytesIO(body)

        def read(self, n: int = -1) -> bytes:
            return self._buf.read(n)

        def __enter__(self) -> _Resp:
            return self

        def __exit__(self, *args: object) -> bool:
            return False

    calls: list[dict[str, Any]] = []

    def fake_safe_urlopen(url: str, **kwargs: Any) -> _Resp:
        calls.append({"url": url, **kwargs})
        return _Resp(json.dumps({"keys": []}).encode("utf-8"))

    monkeypatch.setattr(spiffe_runtime, "safe_urlopen", fake_safe_urlopen)
    jwks = runtime._fetch_jwks()
    assert jwks == {"keys": []}
    assert len(calls) == 1
    assert calls[0]["allow_localhost"] is True
    assert calls[0]["allow_private_targets"] is False

    # Failure scrubs userinfo, path, and query parameters from next_action (origin-only).
    runtime._jwks_cache = None
    monkeypatch.setattr(
        spiffe_runtime,
        "safe_urlopen",
        lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("conn reset")),
    )
    with pytest.raises(spiffe_runtime.SpiffeRuntimeError) as exc_info:
        runtime._fetch_jwks()
    assert "supersecret" not in exc_info.value.next_action
    assert "leakme" not in exc_info.value.next_action
    assert "/spire?" not in exc_info.value.next_action
    assert "https://127.0.0.1:8443" in exc_info.value.next_action
    assert (
        spiffe_runtime._scrub_url_for_error(
            "https://user:pw@spire.example.com:8443/v1/secret-token-path?a=1#frag"  # pragma: allowlist secret
        )
        == "https://spire.example.com:8443"
    )

    # Oversized response is rejected.
    monkeypatch.setenv("KEEPER_MANIFEST_MAX_SPIRE_JWKS_BYTES", "16")
    monkeypatch.setattr(
        spiffe_runtime,
        "safe_urlopen",
        lambda *_a, **_kw: _Resp(b'{"keys": ["' + b"A" * 64 + b'"]}'),
    )
    with pytest.raises(spiffe_runtime.SpiffeRuntimeError, match="size limit"):
        runtime._fetch_jwks()

    # Non-loopback hostname passes allow_localhost=False to both require_safe_url and safe_urlopen.
    remote = spiffe_runtime.SpiffeRuntime(
        jwks_url="https://spire.example.com:8443",
        trust_domain="acme.com",
    )
    seen_req: list[dict[str, Any]] = []
    seen_open: list[dict[str, Any]] = []
    monkeypatch.setattr(
        spiffe_runtime,
        "require_safe_url",
        lambda url, **kw: seen_req.append(kw) or url,
    )
    monkeypatch.setattr(
        spiffe_runtime,
        "safe_urlopen",
        lambda url, **kw: seen_open.append(kw) or _Resp(b'{"keys": []}'),
    )
    assert remote._fetch_jwks() == {"keys": []}
    assert seen_req[-1]["allow_localhost"] is False
    assert seen_open[-1]["allow_localhost"] is False


# ---------------------------------------------------------------------------
# #8 Medium: Pulumi env strip, cmd_drift_watch signature check, cmd_history redact
# ---------------------------------------------------------------------------


def test_pulumi_strips_ambient_keeper_env_and_rejects_leading_dash(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import importlib.util

    pulumi_init = (
        Path(__file__).resolve().parents[2]
        / "integrations"
        / "pulumi"
        / "keeper_pam"
        / "__init__.py"
    )
    spec = importlib.util.spec_from_file_location("pulumi_keeper_pam_sec_test", pulumi_init)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    with pytest.raises(ValueError, match="invalid manifest_path"):
        mod._execute_keeper_manifest_raw("plan", "-evil.yaml", {})

    monkeypatch.setenv("KEEPER_PASSWORD", "ambient-secret")
    monkeypatch.setenv("KSM_CONFIG", "ambient-ksm")
    monkeypatch.setenv("KEEPER_MANIFEST_LOGIN_HELPER", "/tmp/evil-helper")
    captured: dict[str, Any] = {}

    def fake_run(args: list[str], **kwargs: Any) -> Any:
        captured["args"] = args
        captured["env"] = kwargs["env"]
        return types.SimpleNamespace(returncode=0, stdout="{}", stderr="")

    with patch.object(mod.subprocess, "run", side_effect=fake_run):
        monkeypatch.setattr(
            mod,
            "_resolve_keeper_manifest_executable",
            lambda _path: ("/usr/local/bin/keeper-manifest", "/usr/bin:/bin"),
        )
        mod._execute_keeper_manifest_raw(
            "plan", "manifest.yaml", {"KEEPER_EMAIL": "bot@example.com"}
        )
    assert Path(captured["args"][0]).name == "keeper-manifest"
    assert captured["args"][1:5] == [
        "plan",
        "manifest.yaml",
        "--provider",
        "commander",
    ]
    assert "KEEPER_PASSWORD" not in captured["env"]
    assert "KSM_CONFIG" not in captured["env"]
    assert "KEEPER_MANIFEST_LOGIN_HELPER" not in captured["env"]
    assert captured["env"]["KEEPER_EMAIL"] == "bot@example.com"


def test_cmd_drift_watch_signature_filter_and_no_blind_pop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import keeper_manifest.cli.cmd_drift_watch as cmd_drift_watch
    from keeper_manifest.cli import main

    mf = tmp_path / "m.yaml"
    mf.write_text("schema: pam-environment.v1\nname: t\n", encoding="utf-8")
    monkeypatch.setenv("KEEPER_MANIFEST_PREVIEW", "drift-watch")
    monkeypatch.setattr(cmd_drift_watch, "_git_working_tree_is_clean", lambda cwd=None: True)

    # Older WatchConfig lacking require_clean_git must refuse --auto-apply --require-clean-git.
    class OldWatchConfig:
        def __init__(
            self, manifest_paths: list[str], poll_interval_seconds: int = 300, **_: Any
        ) -> None:
            raise TypeError("internal constructor bug")

    # Non-var-kw WatchConfig without require_clean_git -> refused.
    class StrictOldWatchConfig:
        def __init__(
            self,
            manifest_paths: list[str],
            poll_interval_seconds: int = 300,
            github_repo: str | None = None,
            github_token: str | None = None,
            pr_base_branch: str = "main",
            dry_run: bool = False,
            slack_webhook_url: str | None = None,
            slack_channel: str | None = None,
            servicenow_instance: str | None = None,
            servicenow_api_key: str | None = None,
        ) -> None:
            self.manifest_paths = manifest_paths

    monkeypatch.setattr(
        cmd_drift_watch, "_load_drift_watch", lambda: (StrictOldWatchConfig, lambda _c: None)
    )
    res = CliRunner().invoke(main, ["drift-watch", "--auto-apply", "--require-clean-git", str(mf)])
    assert res.exit_code != 0
    assert "not implemented" in res.output

    # Unrelated TypeError must propagate rather than silently dropping kwargs.
    monkeypatch.setattr(
        cmd_drift_watch, "_load_drift_watch", lambda: (OldWatchConfig, lambda _c: None)
    )
    with pytest.raises(TypeError, match="internal constructor bug"):
        CliRunner().invoke(main, ["drift-watch", str(mf)], catch_exceptions=False)


def test_cmd_history_redacts_stderr_on_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    from keeper_manifest.cli import cmd_history

    canary = "HistorySecretPassword123!"  # pragma: allowlist secret
    monkeypatch.setattr(
        cmd_history.subprocess,
        "run",
        lambda *_a, **_kw: types.SimpleNamespace(
            returncode=1, stdout="", stderr=f"login failed password={canary}"
        ),
    )
    with pytest.raises(click.ClickException) as exc_info:
        cmd_history._run_audit_log_report()
    assert canary not in exc_info.value.format_message()


# ---------------------------------------------------------------------------
# #9 Medium: cspm_bridge strict sha256= prefix + replay protection
# ---------------------------------------------------------------------------


def test_cspm_bridge_requires_sha256_prefix_and_blocks_replay(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import hashlib
    import hmac

    from keeper_manifest.integrations import cspm_bridge

    cspm_bridge._REPLAY_CACHE.clear()
    secret = "cspm-test-secret"  # pragma: allowlist secret
    monkeypatch.setenv("CSPM_WEBHOOK_SECRET", secret)
    body = b'{"finding_type":"OPEN_SSH","severity":"high","resource_id":"sg-1"}'
    digest = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()

    assert cspm_bridge.verify_hmac(body, digest, secret) is False
    assert cspm_bridge.verify_hmac(body, f"sha256={digest}", secret) is True

    first = cspm_bridge.handle_webhook(body, f"sha256={digest}", remediation_rules=[])
    assert first["action"] == "skip"
    assert first.get("reason") is None

    # Exact replay blocked.
    replay = cspm_bridge.handle_webhook(body, f"sha256={digest}", remediation_rules=[])
    assert replay["action"] == "skip"
    assert replay["reason"] == "duplicate_delivery"

    # Whitespace/key-reordered equivalent JSON replay also blocked.
    body_reordered = b'{"resource_id": "sg-1", "severity": "high", "finding_type": "OPEN_SSH"}'
    sig_reordered = (
        "sha256=" + hmac.new(secret.encode(), body_reordered, hashlib.sha256).hexdigest()
    )
    replay2 = cspm_bridge.handle_webhook(body_reordered, sig_reordered, remediation_rules=[])
    assert replay2["reason"] == "duplicate_delivery"


# ---------------------------------------------------------------------------
# Low: audit.py, precommit install/emit, adoption engine, langchain, scanner
# ---------------------------------------------------------------------------


def test_audit_http_post_blocks_remote_http_and_scrubs_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import urllib.error

    from keeper_manifest.cli._run import audit

    dispatched: list[tuple[object, dict[str, object]]] = []
    monkeypatch.setattr(
        audit,
        "safe_urlopen",
        lambda *a, **kw: dispatched.append((a, kw)),
    )
    for bad_url in (
        "http://example.com/audit",
        "http://127.0.0.1:9999/audit",
        "https://169.254.169.254/latest/meta-data/",
    ):
        with pytest.raises(ValueError):
            audit._http_post(bad_url, "{}")
    assert dispatched == []

    with pytest.raises(ValueError, match="http"):
        audit._require_http_url("http://example.com/audit")

    with pytest.raises(ValueError, match="http"):
        audit._require_http_url("http://127.0.0.1:9999/audit")

    with pytest.raises(ValueError, match="userinfo"):
        audit._http_post(
            "https://u:supersecret@example.com/audit?token=leak",  # pragma: allowlist secret
            "{}",
        )
    monkeypatch.setattr(
        "socket.getaddrinfo",
        lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 443))],
    )
    captured_kwargs: list[dict[str, object]] = []

    def _boom_urlopen(*_a: object, **kw: object) -> object:
        captured_kwargs.append(dict(kw))
        raise urllib.error.URLError("boom")

    monkeypatch.setattr(audit, "safe_urlopen", _boom_urlopen)
    with pytest.raises(RuntimeError) as exc_info:
        audit._http_post(
            "https://example.com/audit?token=leak",
            "{}",
        )
    assert "leak" not in str(exc_info.value)
    assert captured_kwargs == [{"timeout": 5, "allow_http": False, "allow_localhost": False}]


def test_precommit_install_emit_and_adoption_reject_symlinks_and_set_strict_modes(
    tmp_path: Path,
) -> None:
    from rich.console import Console

    from keeper_manifest.cli._precommit import emit, install
    from keeper_manifest.core.adoption import engine

    if os.name == "nt":
        pytest.skip("POSIX symlink/mode checks")

    target = tmp_path / "target.txt"
    target.write_text("do not overwrite", encoding="utf-8")

    # precommit install refuses symlinked hook and writes 0o700 on real install.
    hooks_dir = tmp_path / "hooks"
    hooks_dir.mkdir()
    hook_link = hooks_dir / "pre-commit"
    hook_link.symlink_to(target)
    res_install_sym = CliRunner().invoke(install.install_cmd, ["--hooks-dir", str(hooks_dir)])
    assert res_install_sym.exit_code != 0
    assert target.read_text(encoding="utf-8") == "do not overwrite"

    hook_link.unlink()
    res_install_ok = CliRunner().invoke(install.install_cmd, ["--hooks-dir", str(hooks_dir)])
    assert res_install_ok.exit_code == 0
    assert stat.S_IMODE(hook_link.stat().st_mode) == 0o700

    # precommit emit refuses symlink and writes 0o600.
    emit_link = tmp_path / "emit-link.yaml"
    emit_link.symlink_to(target)
    res_emit_sym = CliRunner().invoke(emit.emit_cmd, ["a.py:1", "--out", str(emit_link)])
    assert res_emit_sym.exit_code != 0

    emit_ok = tmp_path / "emit-ok.yaml"
    res_emit_ok = CliRunner().invoke(emit.emit_cmd, ["a.py:1", "--out", str(emit_ok)])
    assert res_emit_ok.exit_code == 0
    assert stat.S_IMODE(emit_ok.stat().st_mode) == 0o600

    # adoption engine refuses symlink and writes 0o600.
    adopt_link = tmp_path / "adopt-link.yaml"
    adopt_link.symlink_to(target)
    assert engine._write_output_manifest(adopt_link, "x: 1\n", Console(file=io.StringIO())) is False

    adopt_ok = tmp_path / "adopt-ok.yaml"
    assert engine._write_output_manifest(adopt_ok, "x: 1\n", Console(file=io.StringIO())) is True
    assert stat.S_IMODE(adopt_ok.stat().st_mode) == 0o600


def test_langchain_plan_fails_closed_without_summary_and_sanitizes_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from keeper_manifest.integrations import langchain

    mf = tmp_path / "m.yaml"
    mf.write_text("schema: keeper-vault.v1\nrecords: []\n", encoding="utf-8")
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws-leak")  # pragma: allowlist secret
    monkeypatch.setattr(langchain, "_LANGCHAIN_AVAILABLE", True)

    captured: dict[str, Any] = {}

    import os

    def fake_run(command: object, **kwargs: Any) -> Any:
        captured["env"] = kwargs.get("env")
        stdout_fd = kwargs.get("stdout")
        if isinstance(stdout_fd, int):
            os.write(stdout_fd, b'{"not_summary": true}')
        return types.SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

    monkeypatch.setattr(langchain, "_resolve_km_bin", lambda: "/usr/local/bin/keeper-manifest")
    monkeypatch.setattr(
        langchain.UserCommandExec,
        "resolve_and_audit",
        lambda argv, *, cwd=None, search_path=None: types.SimpleNamespace(
            executable=argv[0],
            args=tuple(argv[1:]),
            cwd=str(cwd) if cwd is not None else None,
        ),
    )
    monkeypatch.setattr(langchain.UserCommandExec, "run", fake_run)
    plan_tool = langchain.KeeperManifestPlanTool()
    out = plan_tool._run(str(mf))
    assert out.startswith("PLAN ERROR")
    assert "summary" in out
    assert "AWS_SECRET_ACCESS_KEY" not in captured["env"]

    apply_tool = langchain.KeeperManifestApplyTool()
    apply_tool._run(str(mf), dry_run=True)
    assert "AWS_SECRET_ACCESS_KEY" not in captured["env"]


def test_secret_scanner_bridge_rejects_leading_dash_scoped_manifest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.integrations import secret_scanner_bridge

    monkeypatch.setattr(
        secret_scanner_bridge,
        "_scoped_rotation_manifest",
        lambda uid, path: ("-evil.yaml", None),
    )
    res = secret_scanner_bridge.trigger_rotation("db.prod", "ignored.yaml")
    assert res["triggered"] is False
    assert res.get("supported") is False


# ---------------------------------------------------------------------------
# S5: cmd_env ambiguous manifest selection & agent_broker duplicate token names
# ---------------------------------------------------------------------------


def test_cmd_env_rejects_multiple_manifests_with_refs(tmp_path: Path) -> None:
    from keeper_manifest.cli.cmd_env import _find_manifest_with_refs

    content = (
        "schema: keeper-vault.v1\n"
        "records:\n"
        "  - uid_ref: db\n"
        "    password_ksm_ref: 'AbCdEfGhIjKlMnOpQrStUv:password'\n"  # pragma: allowlist secret
    )
    (tmp_path / "a.yaml").write_text(content, encoding="utf-8")
    (tmp_path / "b.yaml").write_text(content, encoding="utf-8")
    with pytest.raises(click.UsageError, match="--manifest"):
        _find_manifest_with_refs(tmp_path)


def test_agent_broker_rejects_duplicate_token_names() -> None:
    from pydantic import ValidationError

    from keeper_manifest.core.agent_broker import _find_token
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.core.models_ai_token import AiCapabilityToken, AiTokenManifestV1

    dup_tokens_raw = [
        {
            "name": "ci-bot",
            "agent_uid_ref": "agent.ci-bot",
            "ttl_seconds": 3600,
            "resources": [{"uid_ref": "db.prod"}],
        },
        {
            "name": "ci-bot",
            "agent_uid_ref": "agent.ci-bot-2",
            "ttl_seconds": 60,
            "resources": [{"uid_ref": "db.staging"}],
        },
    ]
    with pytest.raises(ValidationError, match="duplicate token name"):
        AiTokenManifestV1.model_validate(
            {"schema": "ai-token.v1", "name": "dup-test", "tokens": dup_tokens_raw}
        )

    manifest = AiTokenManifestV1.model_construct(
        schema_="ai-token.v1",
        name="dup-test",
        tokens=[AiCapabilityToken.model_validate(t) for t in dup_tokens_raw],
    )
    with pytest.raises(CapabilityError, match="duplicate token name"):
        _find_token(manifest, identity_id="ci-bot")


def test_eso_bridge_healthy_ksm_miss_never_falls_back_and_scrubs_commander_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.integrations import eso_bridge

    monkeypatch.setenv("KSM_CONFIG_FILE", "/fake/ksm.json")
    monkeypatch.setenv("ESO_BRIDGE_ALLOW_COMMANDER_FALLBACK", "1")
    monkeypatch.setenv(
        "ESO_BRIDGE_CLIENT_SCOPES", '{"tok": {"AAAAAAAAAAAAAAAAAAAAAA": ["password"]}}'
    )
    with (
        patch.object(eso_bridge, "_resolve_via_ksm", return_value=None),
        patch.object(eso_bridge, "_resolve_via_commander") as mock_cmd,
    ):
        assert eso_bridge._resolve_uid_ref("AAAAAAAAAAAAAAAAAAAAAA") is None
    mock_cmd.assert_not_called()

    # Even on KSM backend failure, fallback is refused without ESO_BRIDGE_CLIENT_SCOPES.
    monkeypatch.delenv("ESO_BRIDGE_CLIENT_SCOPES", raising=False)

    def _fail_ksm(_uid: str) -> None:
        eso_bridge._KSM_BACKEND_FAILED.set(True)
        return None

    with (
        patch.object(eso_bridge, "_resolve_via_ksm", side_effect=_fail_ksm),
        patch.object(eso_bridge, "_resolve_via_commander") as mock_cmd2,
    ):
        assert eso_bridge._resolve_uid_ref("AAAAAAAAAAAAAAAAAAAAAA") is None
    mock_cmd2.assert_not_called()

    # _commander_subprocess_env strips unrelated ambient secrets.
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws-secret")  # pragma: allowlist secret
    monkeypatch.setenv("KSM_CONFIG_BASE64", "ksm-secret")
    monkeypatch.setenv("ESO_BRIDGE_TOKEN", "bridge-secret")  # pragma: allowlist secret
    monkeypatch.setenv("KEEPER_EMAIL", "svc@example.com")
    env = eso_bridge._commander_subprocess_env()
    assert env.get("KEEPER_EMAIL") == "svc@example.com"
    for blocked in ("AWS_SECRET_ACCESS_KEY", "KSM_CONFIG_BASE64", "ESO_BRIDGE_TOKEN"):
        assert blocked not in env


def test_cmd_env_blocks_dangerous_export_names_and_symlink_reveal(tmp_path: Path) -> None:
    from keeper_manifest.cli import main

    mf = tmp_path / "danger.yaml"
    mf.write_text(
        "schema: keeper-vault.v1\n"
        "records:\n"
        "  - uid_ref: db\n"
        "    env_var: LD_PRELOAD\n"
        "    password_ksm_ref: 'AbCdEfGhIjKlMnOpQrStUv:password'\n",  # pragma: allowlist secret
        encoding="utf-8",
    )
    res_exp = CliRunner().invoke(main, ["--provider", "mock", "env", "--export", str(mf)])
    assert res_exp.exit_code != 0
    assert "LD_PRELOAD" in res_exp.output

    if os.name != "nt":
        sym = tmp_path / "sym.yaml"
        sym.symlink_to(mf)
        res_sym = CliRunner().invoke(main, ["--provider", "mock", "env", "--reveal", str(sym)])
        assert res_sym.exit_code != 0
        assert "symlink" in res_sym.output


def test_drift_watch_plan_env_scrub_and_unimplemented_flags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from keeper_manifest_drift_watch.drift_watch import (
        WatchConfig,
        _plan_subprocess_env,
        watch_loop,
    )

    monkeypatch.setenv("GITHUB_TOKEN", "ghp-leak")  # pragma: allowlist secret
    monkeypatch.setenv("GH_TOKEN", "gh-leak")  # pragma: allowlist secret
    monkeypatch.setenv("SERVICENOW_API_KEY", "sn-leak")  # pragma: allowlist secret
    monkeypatch.setenv("KEEPER_MANIFEST_SLACK_WEBHOOK", "https://hooks.slack.com/x")
    monkeypatch.setenv("KEEPER_EMAIL", "svc@example.com")
    plan_env = _plan_subprocess_env()
    assert plan_env.get("KEEPER_EMAIL") == "svc@example.com"
    for blocked in (
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "SERVICENOW_API_KEY",
        "KEEPER_MANIFEST_SLACK_WEBHOOK",
    ):
        assert blocked not in plan_env

    with pytest.raises(NotImplementedError, match="auto-apply"):
        watch_loop(WatchConfig(manifest_paths=[str(tmp_path / "m.yaml")], auto_apply=True))
    with pytest.raises(NotImplementedError, match="git-poll"):
        watch_loop(WatchConfig(manifest_paths=[str(tmp_path / "m.yaml")], git_poll=True))


def test_slack_gate_post_calls_raise_for_status(monkeypatch: pytest.MonkeyPatch) -> None:
    import urllib.error

    from keeper_manifest.integrations import slack_gate

    def _http_err(*_a: Any, **_kw: Any) -> Any:
        raise urllib.error.HTTPError(
            "https://slack.com/api/chat.postMessage", 500, "Internal Server Error", None, None
        )

    monkeypatch.setattr(slack_gate, "safe_urlopen", _http_err)
    with pytest.raises(slack_gate.SlackGateError, match="HTTP 500"):
        slack_gate._post_approval_request("C1", "m", "g", "tok")


def test_ksm_ref_pattern_style_cp1252_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    import io

    from keeper_manifest.cli import cmd_ksm_ref

    class _Cp1252Stdout(io.StringIO):
        encoding = "cp1252"

    monkeypatch.setattr("sys.stdout", _Cp1252Stdout())
    for pat in ("ksm_ref", "env_ref", "generate", "empty", "plain"):
        glyph, _style = cmd_ksm_ref._pattern_style(pat)
        glyph.encode("cp1252")  # must not raise UnicodeEncodeError


def test_write_manifest_document_tmp_cleans_up_on_serialization_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from keeper_manifest.cli._manifest_source import write_manifest_document_tmp

    created_dir = tmp_path / "km-merged-ser-err"
    created_dir.mkdir()
    monkeypatch.setattr("tempfile.mkdtemp", lambda prefix="": str(created_dir))
    with pytest.raises(TypeError):
        write_manifest_document_tmp({"bad": object()}, suffix=".json")
    assert not created_dir.exists()
