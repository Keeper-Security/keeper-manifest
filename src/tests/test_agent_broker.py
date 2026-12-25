"""Unit tests for keeper_manifest.core.agent_broker - mocked KSM acquisition."""

from __future__ import annotations

import json
import textwrap
from pathlib import Path

import pytest

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_MINIMAL_MANIFEST = textwrap.dedent("""\
    schema: ai-token.v1
    name: ci-bot
    version: "1"
    manager: keeper-manifest
    tokens:
      - name: ci-bot
        agent_uid_ref: nhi.ci-bot
        ttl_seconds: 300
        resources:
          - uid_ref: rec.build-secrets
            scope: read
""")

_MULTI_TOKEN_MANIFEST = textwrap.dedent("""\
    schema: ai-token.v1
    name: multi-agent
    version: "1"
    manager: keeper-manifest
    tokens:
      - name: reader-bot
        agent_uid_ref: nhi.reader
        ttl_seconds: 300
        resources:
          - uid_ref: rec.read-only
            scope: read
      - name: writer-bot
        agent_uid_ref: nhi.writer
        ttl_seconds: 600
        resources:
          - uid_ref: rec.write-target
            scope: execute
""")


def _write_manifest(tmp_path: Path, content: str, filename: str = "ci-bot.yaml") -> Path:
    p = tmp_path / filename
    p.write_text(content, encoding="utf-8")
    return p


# ---------------------------------------------------------------------------
# _load_ai_token_manifest
# ---------------------------------------------------------------------------


def test_load_ai_token_manifest_valid(tmp_path: Path) -> None:
    from keeper_manifest.core.agent_broker import _load_ai_token_manifest

    path = _write_manifest(tmp_path, _MINIMAL_MANIFEST)
    manifest = _load_ai_token_manifest(path)
    assert manifest.name == "ci-bot"
    assert len(manifest.tokens) == 1


def test_load_ai_token_manifest_wrong_schema(tmp_path: Path) -> None:
    from keeper_manifest.core.agent_broker import _load_ai_token_manifest
    from keeper_manifest.core.errors import CapabilityError

    bad = textwrap.dedent("""\
        schema: keeper-vault.v1
        name: bad
    """)
    path = tmp_path / "bad.yaml"
    path.write_text(bad)
    with pytest.raises(CapabilityError, match="ai-token.v1"):
        _load_ai_token_manifest(path)


# ---------------------------------------------------------------------------
# _find_token
# ---------------------------------------------------------------------------


def test_find_token_by_name(tmp_path: Path) -> None:
    from keeper_manifest.core.agent_broker import _find_token, _load_ai_token_manifest

    path = _write_manifest(tmp_path, _MULTI_TOKEN_MANIFEST, "multi.yaml")
    manifest = _load_ai_token_manifest(path)
    token = _find_token(manifest, identity_id="writer-bot")
    assert token.name == "writer-bot"
    assert token.ttl_seconds == 600


def test_find_token_single_by_manifest_name(tmp_path: Path) -> None:
    from keeper_manifest.core.agent_broker import _find_token, _load_ai_token_manifest

    path = _write_manifest(tmp_path, _MINIMAL_MANIFEST)
    manifest = _load_ai_token_manifest(path)
    token = _find_token(manifest, identity_id="ci-bot")
    assert token.name == "ci-bot"


def test_find_token_not_found_raises(tmp_path: Path) -> None:
    from keeper_manifest.core.agent_broker import _find_token, _load_ai_token_manifest
    from keeper_manifest.core.errors import CapabilityError

    path = _write_manifest(tmp_path, _MULTI_TOKEN_MANIFEST, "multi.yaml")
    manifest = _load_ai_token_manifest(path)
    with pytest.raises(CapabilityError, match="not found"):
        _find_token(manifest, identity_id="ghost-bot")


# ---------------------------------------------------------------------------
# _resolve_and_validate
# ---------------------------------------------------------------------------


def test_resolve_and_validate_scope_extraction(tmp_path: Path) -> None:
    from keeper_manifest.core.agent_broker import BrokerOptions, _resolve_and_validate

    path = _write_manifest(tmp_path, _MINIMAL_MANIFEST)
    opts = BrokerOptions(
        identity_id="ci-bot",
        child_argv=["echo", "hello"],
        manifest_path=path,
    )
    resolved = _resolve_and_validate(opts)
    assert resolved.scope_uids == ["rec.build-secrets"]
    assert resolved.effective_ttl == 300
    assert resolved.bound_principal == "nhi.ci-bot"


def test_resolve_max_seconds_cap(tmp_path: Path) -> None:
    from keeper_manifest.core.agent_broker import BrokerOptions, _resolve_and_validate

    path = _write_manifest(tmp_path, _MINIMAL_MANIFEST)
    opts = BrokerOptions(
        identity_id="ci-bot",
        child_argv=["true"],
        manifest_path=path,
        max_seconds=120,
    )
    resolved = _resolve_and_validate(opts)
    assert resolved.effective_ttl == 120


def test_resolve_max_seconds_exceeds_manifest_raises(tmp_path: Path) -> None:
    from keeper_manifest.core.agent_broker import BrokerOptions, _resolve_and_validate
    from keeper_manifest.core.errors import CapabilityError

    path = _write_manifest(tmp_path, _MINIMAL_MANIFEST)
    opts = BrokerOptions(
        identity_id="ci-bot",
        child_argv=["true"],
        manifest_path=path,
        max_seconds=999,
    )
    with pytest.raises(CapabilityError, match="exceeds manifest ttl_seconds"):
        _resolve_and_validate(opts)


# ---------------------------------------------------------------------------
# run_agent_identity - dry-run path
# ---------------------------------------------------------------------------


def test_run_agent_identity_dry_run(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    from keeper_manifest.core.agent_broker import BrokerOptions, run_agent_identity

    path = _write_manifest(tmp_path, _MINIMAL_MANIFEST)
    opts = BrokerOptions(
        identity_id="ci-bot",
        child_argv=["npm", "test"],
        manifest_path=path,
        dry_run=True,
    )
    with pytest.raises(SystemExit) as exc_info:
        run_agent_identity(opts)
    assert exc_info.value.code == 0

    out = capsys.readouterr().out
    block = json.loads(out)
    assert block["dry_run"] is True
    assert block["identity_id"] == "ci-bot"
    assert block["scope_resolved"] == ["rec.build-secrets"]
    assert block["child_argv"] == ["npm", "test"]
    assert "No credentials acquired" in block["note"]


# ---------------------------------------------------------------------------
# run_agent_identity - exec path with mocked acquire and exec
# ---------------------------------------------------------------------------


def test_run_agent_identity_exec_path(tmp_path: Path) -> None:
    """Verify acquire → inject → exec call chain without real subprocess."""
    from keeper_manifest.core.agent_broker import BrokerOptions, run_agent_identity

    path = _write_manifest(tmp_path, _MINIMAL_MANIFEST)
    acquired_calls: list[dict] = []
    exec_calls: list[tuple] = []

    def fake_acquire(**kwargs):  # type: ignore[no-untyped-def]
        acquired_calls.append(kwargs)
        return {
            "KEEPER_MANIFEST_IDENTITY": kwargs["identity_id"],
            "KEEPER_MANIFEST_SCOPE": "rec.build-secrets",
        }

    def fake_exec(argv: list[str], env: dict[str, str]) -> None:
        exec_calls.append((argv, env))

    opts = BrokerOptions(
        identity_id="ci-bot",
        child_argv=["npm", "test"],
        manifest_path=path,
        dry_run=False,
        audit_sink=None,
    )
    run_agent_identity(
        opts,
        _acquire_fn=fake_acquire,
        _exec_fn=fake_exec,
        _base_env={"PATH": "/usr/bin"},
    )

    assert len(acquired_calls) == 1
    assert acquired_calls[0]["identity_id"] == "ci-bot"
    assert acquired_calls[0]["scope_uids"] == ["rec.build-secrets"]

    assert len(exec_calls) == 1
    argv, env = exec_calls[0]
    assert argv == ["npm", "test"]
    assert env["KEEPER_MANIFEST_IDENTITY"] == "ci-bot"
    assert env["PATH"] == "/usr/bin"


# ---------------------------------------------------------------------------
# _find_manifest - discovery
# ---------------------------------------------------------------------------


def test_find_manifest_explicit(tmp_path: Path) -> None:
    from keeper_manifest.core.agent_broker import _find_manifest

    path = _write_manifest(tmp_path, _MINIMAL_MANIFEST)
    result = _find_manifest("ci-bot", explicit=path)
    assert result == path


def test_find_manifest_not_found_raises(tmp_path: Path) -> None:
    from keeper_manifest.core.agent_broker import _find_manifest
    from keeper_manifest.core.errors import CapabilityError

    with pytest.raises(CapabilityError, match="no ai-token.v1 manifest found"):
        _find_manifest("ghost-bot", explicit=None)


# ---------------------------------------------------------------------------
# KM-37 + S3C-CT-02 Stage 1 RED behavioral locks
# ---------------------------------------------------------------------------


def test_km37_broker_strict_call_ordering_and_pre_exec_audit_before_exec(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify resolve -> acquire -> pre-exec audit -> build_child_env -> exec_child."""
    import keeper_manifest.cli._run.audit as run_audit
    import keeper_manifest.cli._run.inject as run_inject
    import keeper_manifest.core.agent_broker as agent_broker
    from keeper_manifest.core.agent_broker import BrokerOptions, run_agent_identity

    manifest_text = _MINIMAL_MANIFEST.replace("ttl_seconds: 300", "ttl_seconds: 1200")
    manifest_path = _write_manifest(tmp_path, manifest_text)
    audit_file = tmp_path / "pre-exec-audit.jsonl"

    high_canary = "kmBr0k3rHighEntr0pyCanary9xQ7zP2w"
    low_canary = "correct-horse-battery-staple-broker-passphrase-2026"

    call_order: list[str] = []
    orig_resolve = agent_broker._resolve_and_validate
    orig_write_audit = run_audit.write_audit_record
    orig_build_env = run_inject.build_child_env

    def tracked_resolve(opts: BrokerOptions) -> agent_broker.ResolvedIdentity:
        call_order.append("resolve_identity")
        return orig_resolve(opts)

    def tracked_acquire(**kwargs: object) -> dict[str, str]:
        call_order.append("acquire")
        return {
            "KEEPER_PASSWORD": high_canary,
            "KSM_TOKEN": low_canary,
            "KEEPER_MANIFEST_IDENTITY": str(kwargs["identity_id"]),
            "KEEPER_MANIFEST_SCOPE": "rec.build-secrets",
            "KEEPER_MANIFEST_TTL_SECONDS": str(kwargs["ttl_seconds"]),
        }

    def tracked_write_audit(*args: object, **kwargs: object) -> None:
        call_order.append("pre_exec_audit")
        orig_write_audit(*args, **kwargs)  # type: ignore[arg-type]

    def tracked_build_env(*args: object, **kwargs: object) -> dict[str, str]:
        call_order.append("build_child_env")
        return orig_build_env(*args, **kwargs)  # type: ignore[arg-type]

    audit_snapshot_at_exec: list[str] = []

    def tracked_exec(argv: list[str], env: dict[str, str]) -> None:
        assert call_order == [
            "resolve_identity",
            "acquire",
            "pre_exec_audit",
            "build_child_env",
        ]
        assert audit_file.is_file(), "pre-exec audit sink must be flushed before exec_child"
        audit_snapshot_at_exec.extend(audit_file.read_text(encoding="utf-8").splitlines())
        call_order.append("exec_child")
        assert env["KEEPER_PASSWORD"] == high_canary
        assert env["KSM_TOKEN"] == low_canary

    monkeypatch.setattr(agent_broker, "_resolve_and_validate", tracked_resolve)
    monkeypatch.setattr(run_audit, "write_audit_record", tracked_write_audit)
    monkeypatch.setattr(run_inject, "build_child_env", tracked_build_env)

    opts = BrokerOptions(
        identity_id="ci-bot",
        child_argv=[
            "/usr/local/bin/worker",
            "ci-bot",
            "rec.build-secrets",
            "1200",
            high_canary,
            low_canary,
        ],
        manifest_path=manifest_path,
        dry_run=False,
        audit_sink=str(audit_file),
    )
    run_agent_identity(
        opts,
        _acquire_fn=tracked_acquire,
        _exec_fn=tracked_exec,
        _base_env={"PATH": "/usr/local/bin:/usr/bin", "HOME": "/Users/ci"},
    )

    assert call_order == [
        "resolve_identity",
        "acquire",
        "pre_exec_audit",
        "build_child_env",
        "exec_child",
    ]
    assert len(audit_snapshot_at_exec) == 1
    raw_line = audit_snapshot_at_exec[0]
    assert high_canary not in raw_line
    assert low_canary not in raw_line
    parsed = json.loads(raw_line)
    assert parsed.get("audit_phase") == "pre_exec_intent"
    assert parsed["exit_code"] is None
    assert parsed["duration_seconds"] is None
    assert "ci-bot" in parsed["child_argv"]
    assert "rec.build-secrets" in parsed["child_argv"]
    assert "1200" in parsed["child_argv"]


def test_km37_broker_zero_exec_on_invalid_identity_acquire_failure_or_sink_failure(
    tmp_path: Path,
) -> None:
    """0 child executions on invalid identity/TTL, acquire failure, or explicit sink failure."""
    from keeper_manifest.cli._run.audit import AuditSinkError
    from keeper_manifest.core.agent_broker import BrokerOptions, run_agent_identity
    from keeper_manifest.core.errors import CapabilityError

    manifest_path = _write_manifest(tmp_path, _MINIMAL_MANIFEST)
    exec_calls: list[list[str]] = []
    acquire_calls: list[str] = []

    def record_exec(argv: list[str], _env: dict[str, str]) -> None:
        exec_calls.append(argv)

    # 1. Invalid identity -> 0 acquire, 0 exec
    with pytest.raises(CapabilityError):
        run_agent_identity(
            BrokerOptions(
                identity_id="nonexistent-identity",
                child_argv=["echo", "never"],
                manifest_path=manifest_path,
            ),
            _acquire_fn=lambda **kw: acquire_calls.append("called") or {},  # type: ignore[func-returns-value]
            _exec_fn=record_exec,
        )
    assert acquire_calls == []
    assert exec_calls == []

    # 2. Acquire failure -> 0 audit writes, 0 exec
    sink_on_acquire_fail = tmp_path / "should-not-exist.jsonl"

    def fail_acquire(**_kwargs: object) -> dict[str, str]:
        raise CapabilityError(reason="scoped credential unavailable", next_action="retry")

    with pytest.raises(CapabilityError, match="scoped credential unavailable"):
        run_agent_identity(
            BrokerOptions(
                identity_id="ci-bot",
                child_argv=["echo", "never"],
                manifest_path=manifest_path,
                audit_sink=str(sink_on_acquire_fail),
            ),
            _acquire_fn=fail_acquire,
            _exec_fn=record_exec,
        )
    assert exec_calls == []
    assert not sink_on_acquire_fail.exists()

    # 3. Explicit audit sink failure -> raises AuditSinkError with scrubbed canaries, 0 exec
    high_canary = "kmSinkFailHighEntr0py9xQ7zP2w"  # pragma: allowlist secret
    low_canary = "correct-horse-battery-staple-sink-fail-2026"

    def ok_acquire(**_kwargs: object) -> dict[str, str]:
        return {
            "KEEPER_PASSWORD": high_canary,
            "KSM_TOKEN": low_canary,
            "KEEPER_MANIFEST_IDENTITY": "ci-bot",
            "KEEPER_MANIFEST_SCOPE": "rec.build-secrets",
            "KEEPER_MANIFEST_TTL_SECONDS": "300",
        }

    bad_sink = f"/dev/null/impossible/{high_canary}/{low_canary}/audit.jsonl"
    with pytest.raises(AuditSinkError) as sink_exc:
        run_agent_identity(
            BrokerOptions(
                identity_id="ci-bot",
                child_argv=["echo", "never"],
                manifest_path=manifest_path,
                audit_sink=bad_sink,
            ),
            _acquire_fn=ok_acquire,
            _exec_fn=record_exec,
        )
    assert exec_calls == []
    assert high_canary not in str(sink_exc.value)
    assert low_canary not in str(sink_exc.value)


def test_km37_broker_dry_run_acquires_zero_and_execs_zero(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """dry_run acquires 0 credentials, writes 0 audit rows, and executes 0 children."""
    from keeper_manifest.core.agent_broker import BrokerOptions, run_agent_identity

    manifest_path = _write_manifest(tmp_path, _MINIMAL_MANIFEST)
    audit_file = tmp_path / "dry-run-audit.jsonl"
    acquire_count = 0
    exec_count = 0

    def forbidden_acquire(**_kwargs: object) -> dict[str, str]:
        nonlocal acquire_count
        acquire_count += 1
        raise AssertionError("dry_run must not acquire credentials")

    def forbidden_exec(_argv: list[str], _env: dict[str, str]) -> None:
        nonlocal exec_count
        exec_count += 1
        raise AssertionError("dry_run must not execute child process")

    with pytest.raises(SystemExit) as exc_info:
        run_agent_identity(
            BrokerOptions(
                identity_id="ci-bot",
                child_argv=["python", "job.py"],
                manifest_path=manifest_path,
                dry_run=True,
                audit_sink=str(audit_file),
            ),
            _acquire_fn=forbidden_acquire,
            _exec_fn=forbidden_exec,
        )
    assert exc_info.value.code == 0
    assert acquire_count == 0
    assert exec_count == 0
    assert not audit_file.exists()
    payload = json.loads(capsys.readouterr().out)
    assert payload["dry_run"] is True


def test_km37_resolve_identity_refuses_symlinked_implicit_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Implicit discovery refuses symlinked manifest files when --manifest is omitted."""
    import keeper_manifest.core.agent_broker as agent_broker
    from keeper_manifest.core.agent_broker import BrokerOptions, run_agent_identity
    from keeper_manifest.core.errors import CapabilityError, ManifestError

    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    target_manifest = _write_manifest(outside_dir, _MINIMAL_MANIFEST, "real-ci-bot.yaml")

    work_dir = tmp_path / "work"
    work_dir.mkdir()
    (work_dir / "ci-bot.yaml").symlink_to(target_manifest)

    monkeypatch.chdir(work_dir)
    monkeypatch.setattr(agent_broker, "_MANIFEST_SEARCH_DIRS", [Path(".")])

    exec_called = False

    def track_exec(_argv: list[str], _env: dict[str, str]) -> None:
        nonlocal exec_called
        exec_called = True

    with pytest.raises((CapabilityError, ManifestError)):
        run_agent_identity(
            BrokerOptions(
                identity_id="ci-bot",
                child_argv=["true"],
                manifest_path=None,
            ),
            _acquire_fn=lambda **_kw: {},
            _exec_fn=track_exec,
        )
    assert exec_called is False


def test_km37_resolve_identity_refuses_symlinked_implicit_search_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Implicit discovery refuses symlinked search directories when --manifest is omitted."""
    import keeper_manifest.core.agent_broker as agent_broker
    from keeper_manifest.core.agent_broker import BrokerOptions, run_agent_identity
    from keeper_manifest.core.errors import CapabilityError, ManifestError

    outside_dir = tmp_path / "outside-kit"
    outside_dir.mkdir()
    _write_manifest(outside_dir, _MINIMAL_MANIFEST, "ci-bot.yaml")

    work_dir = tmp_path / "work"
    (work_dir / "examples").mkdir(parents=True)
    (work_dir / "examples" / "agent-kit").symlink_to(outside_dir)

    monkeypatch.chdir(work_dir)
    monkeypatch.setattr(
        agent_broker,
        "_MANIFEST_SEARCH_DIRS",
        [Path("."), Path("examples/agent-kit")],
    )

    exec_called = False

    def track_exec(_argv: list[str], _env: dict[str, str]) -> None:
        nonlocal exec_called
        exec_called = True

    with pytest.raises((CapabilityError, ManifestError)):
        run_agent_identity(
            BrokerOptions(
                identity_id="ci-bot",
                child_argv=["true"],
                manifest_path=None,
            ),
            _acquire_fn=lambda **_kw: {},
            _exec_fn=track_exec,
        )
    assert exec_called is False


def test_km37_resolve_identity_refuses_oversize_implicit_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Implicit discovery refuses >1 MiB manifests instead of silently skipping them."""
    import keeper_manifest.core.agent_broker as agent_broker
    from keeper_manifest.core.agent_broker import BrokerOptions, _resolve_and_validate
    from keeper_manifest.core.errors import CapabilityError, ManifestError
    from keeper_manifest.core.resource_limits import ResourceLimitError

    work_dir = tmp_path / "work"
    kit_dir = work_dir / "examples" / "agent-kit"
    kit_dir.mkdir(parents=True)
    _write_manifest(kit_dir, _MINIMAL_MANIFEST, "ci-bot.yaml")

    oversize_body = _MINIMAL_MANIFEST + "# " + ("a" * (1_048_576 + 4096)) + "\n"
    (work_dir / "bundle.yaml").write_text(oversize_body, encoding="utf-8")

    monkeypatch.chdir(work_dir)
    monkeypatch.setattr(
        agent_broker,
        "_MANIFEST_SEARCH_DIRS",
        [Path("."), Path("examples/agent-kit")],
    )

    with pytest.raises((CapabilityError, ManifestError, ResourceLimitError)) as exc_info:
        _resolve_and_validate(
            BrokerOptions(
                identity_id="ci-bot",
                child_argv=["true"],
                manifest_path=None,
            )
        )
    msg = str(exc_info.value).lower()
    assert any(tok in msg for tok in ("exceed", "limit", "bytes", "oversize", "size"))


def test_km37_resolve_identity_refuses_ambiguous_duplicate_identity_across_implicit_dirs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Duplicate matching identities across implicit search paths must fail closed."""
    import keeper_manifest.core.agent_broker as agent_broker
    from keeper_manifest.core.agent_broker import BrokerOptions, _resolve_and_validate
    from keeper_manifest.core.errors import CapabilityError

    work_dir = tmp_path / "work"
    kit_dir = work_dir / "examples" / "agent-kit"
    kit_dir.mkdir(parents=True)

    # Case 1: duplicate stem + manifest name across implicit search paths
    _write_manifest(work_dir, _MINIMAL_MANIFEST, "ci-bot.yaml")
    _write_manifest(kit_dir, _MINIMAL_MANIFEST, "ci-bot.yaml")

    monkeypatch.chdir(work_dir)
    monkeypatch.setattr(
        agent_broker,
        "_MANIFEST_SEARCH_DIRS",
        [Path("."), Path("examples/agent-kit")],
    )

    with pytest.raises(CapabilityError, match="ambiguous"):
        _resolve_and_validate(
            BrokerOptions(
                identity_id="ci-bot",
                child_argv=["true"],
                manifest_path=None,
            )
        )

    # Case 2: distinct file/manifest names but duplicate token identity across implicit dirs
    (work_dir / "ci-bot.yaml").unlink()
    (kit_dir / "ci-bot.yaml").unlink()
    _write_manifest(
        work_dir,
        _MINIMAL_MANIFEST.replace("name: ci-bot\n", "name: bundle-one\n", 1),
        "alpha.yaml",
    )
    _write_manifest(
        kit_dir,
        _MINIMAL_MANIFEST.replace("name: ci-bot\n", "name: bundle-two\n", 1),
        "beta.yaml",
    )

    with pytest.raises(CapabilityError, match="ambiguous"):
        _resolve_and_validate(
            BrokerOptions(
                identity_id="ci-bot",
                child_argv=["true"],
                manifest_path=None,
            )
        )

    # Explicit --manifest resolves cleanly without ambiguity error
    explicit_resolved = _resolve_and_validate(
        BrokerOptions(
            identity_id="ci-bot",
            child_argv=["true"],
            manifest_path=work_dir / "alpha.yaml",
        )
    )
    assert explicit_resolved.token.name == "ci-bot"


def test_km37_acquire_fail_closed_unless_passthrough_labeled_unscoped_unenforced(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Missing scoped minting fails closed; opt-in passthrough warns unscoped & unenforced."""
    from keeper_manifest.cli._run.acquire import acquire_credential
    from keeper_manifest.core.errors import CapabilityError

    cfg_file = tmp_path / "ksm-config.json"
    cfg_file.write_text('{"hostname": "keepersecurity.com"}', encoding="utf-8")

    monkeypatch.delenv("KEEPER_MANIFEST_RUN_ALLOW_PASSTHROUGH", raising=False)
    with pytest.raises(CapabilityError, match="cannot mint scoped credentials"):
        acquire_credential(
            scope_uids=["rec.build-secrets"],
            identity_id="ci-bot",
            ttl_seconds=300,
            ksm_config_path=cfg_file,
        )

    monkeypatch.setenv("KEEPER_MANIFEST_RUN_ALLOW_PASSTHROUGH", "0")
    with pytest.raises(CapabilityError, match="cannot mint scoped credentials"):
        acquire_credential(
            scope_uids=["rec.build-secrets"],
            identity_id="ci-bot",
            ttl_seconds=300,
            ksm_config_path=cfg_file,
        )

    monkeypatch.setenv("KEEPER_MANIFEST_RUN_ALLOW_PASSTHROUGH", "1")
    creds = acquire_credential(
        scope_uids=["rec.build-secrets"],
        identity_id="ci-bot",
        ttl_seconds=300,
        ksm_config_path=cfg_file,
    )
    err_text = capsys.readouterr().err.lower()
    assert "warning" in err_text
    assert "unscoped" in err_text
    assert "unenforced" in err_text
    assert creds["KEEPER_MANIFEST_IDENTITY"] == "ci-bot"
    assert creds["KEEPER_MANIFEST_SCOPE"] == "rec.build-secrets"


def test_km37_acquired_credentials_exposes_only_non_empty_provenance_bounded_secrets() -> None:
    """AcquiredCredentials.acquired_secret_values excludes broker metadata and empty strings."""
    from keeper_manifest.cli._run.acquire import AcquiredCredentials, acquire_credentials

    high_canary = "kmAcqCredHighEntr0pyCanary4vL8xP2q"  # pragma: allowlist secret
    low_canary = "correct-horse-battery-staple-acquired-cred-2026"

    bundle = acquire_credentials(
        scope_uids=["rec.build-secrets"],
        identity_id="ci-bot",
        ttl_seconds=300,
        _acquire_fn=lambda **_kw: {
            "KEEPER_MANIFEST_IDENTITY": "ci-bot",
            "KEEPER_MANIFEST_SCOPE": "rec.build-secrets",
            "KEEPER_MANIFEST_TTL_SECONDS": "300",
            "KEEPER_MANIFEST_KSM_CONFIG": "/tmp/non-secret-path.json",
            "EMPTY_SECRET": "",
            "KEEPER_PASSWORD": high_canary,
            "KSM_TOKEN": low_canary,
            "DUPLICATE_SECRET": high_canary,
        },
    )

    assert isinstance(bundle, AcquiredCredentials)
    assert bundle.acquired_secret_values == (high_canary, low_canary)
    assert "ci-bot" not in bundle.acquired_secret_values
    assert "rec.build-secrets" not in bundle.acquired_secret_values
    assert "300" not in bundle.acquired_secret_values
    assert "" not in bundle.acquired_secret_values
