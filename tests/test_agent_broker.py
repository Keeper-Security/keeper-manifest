"""Unit tests for keeper_manifest.core.agent_broker — mocked KSM acquisition."""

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
# run_agent_identity — dry-run path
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
# run_agent_identity — exec path with mocked acquire and exec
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
# _find_manifest — discovery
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
