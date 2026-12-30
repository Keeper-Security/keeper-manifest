"""Regression tests - route ``enterprise-info`` through in-process Commander.

Background
----------
Phase D (MC admin user creation) revealed that ``_run_enterprise_info_cmd``
unconditionally shells out to the system ``keeper`` binary via
``subprocess.run``. The local ``~/.keeper/commander-config.json`` has
``user: None``, so the subprocess prompts interactively at
``User(Email):`` and exits ``rc=1``. The ``with-msp-auth.sh`` wrapper
injects ``KEEPER_MANIFEST_LOGIN_HELPER=ksm`` + KSM record UID - but those
env vars are consumed by the **in-process** ``KsmLoginHelper`` only and
never reach the subprocess child.

The fix mirrors the existing routing for ``ls`` / ``get`` /
``pam gateway list`` / ``pam config list`` at
``transport.py:148-166``: when an in-process Commander session is
plausibly available we run the command via ``EnterpriseInfoCommand``
inside the parent process, sharing the apply-time auth context. Plain
installs without a helper or env creds fall back to subprocess so we
don't break those.

These tests cover three contracts:

1. When an authenticated in-process session is available, the in-process
   ``EnterpriseInfoCommand`` is invoked and **no** subprocess is spawned.
2. When no in-process session is available the legacy subprocess path
   still runs (backwards compatibility for plain installs).
3. The in-process command receives the kwargs needed to produce JSON
   list output matching what the subprocess form returns, so
   ``discover_enterprise`` callers keep working without change.
"""

from __future__ import annotations

import subprocess
import types
from typing import Any

import pytest

from keeper_manifest.providers.commander_cli import CommanderCliProvider


class _RecordingEnterpriseInfoCommand:
    """Stand-in for ``keepercommander.commands.enterprise.EnterpriseInfoCommand``.

    Records each ``execute(params, **kwargs)`` invocation and returns a
    JSON string shaped like the real command would for ``--format json``.
    The real command class defers to ``dump_report_data(rows, headers,
    fmt='json')`` which returns ``json.dumps`` of a list of dict rows.

    ``get_parser`` returns the real ``enterprise_info_parser`` so the
    in-process routing's ``parser.parse_args`` exercises the same argv
    surface a subprocess invocation would.
    """

    invocations: list[dict[str, Any]] = []

    def __init__(self) -> None:
        type(self).invocations = []
        self.payload = '[{"node_id": 1, "name": "RootCo"}]'

    def get_parser(self) -> Any:
        from keepercommander.commands.enterprise import enterprise_info_parser

        return enterprise_info_parser

    def execute(self, params: Any, **kwargs: Any) -> str:
        type(self).invocations.append({"params": params, "kwargs": dict(kwargs)})
        return self.payload


def _install_fake_enterprise_info_command(
    monkeypatch: pytest.MonkeyPatch,
) -> type[_RecordingEnterpriseInfoCommand]:
    """Substitute ``EnterpriseInfoCommand`` on the real Commander module.

    ``_run_enterprise_info_in_process`` imports
    ``EnterpriseInfoCommand`` lazily from
    ``keepercommander.commands.enterprise``. We swap only the command
    class attribute on the real module so the rest of the surface (most
    importantly ``enterprise_info_parser`` and any other state the
    parser captures from argparse module-level globals) keeps working.
    ``api.sync_down`` / ``api.query_enterprise`` are noop'd so we don't
    need a live Keeper session in unit tests.
    """
    from keepercommander import api as api_mod
    from keepercommander.commands import enterprise as enterprise_mod

    monkeypatch.setattr(enterprise_mod, "EnterpriseInfoCommand", _RecordingEnterpriseInfoCommand)
    monkeypatch.setattr(api_mod, "sync_down", lambda _p: None, raising=False)
    monkeypatch.setattr(api_mod, "query_enterprise", lambda _p: None, raising=False)
    return _RecordingEnterpriseInfoCommand


def _make_provider(monkeypatch: pytest.MonkeyPatch) -> CommanderCliProvider:
    monkeypatch.setattr(
        "keeper_manifest.providers.commander_cli.resolve_safe_keeper_executable",
        lambda _bin: "/usr/bin/keeper",
    )
    return CommanderCliProvider(folder_uid="fld")


def _clear_in_process_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make ``_can_attempt_in_process_login`` return False when keeper_params is None."""
    for var in (
        "KEEPER_MANIFEST_LOGIN_HELPER",
        "KEEPER_EMAIL",
        "KEEPER_PASSWORD",
        "KEEPER_TOTP_SECRET",
    ):
        monkeypatch.delenv(var, raising=False)


def test_discover_enterprise_uses_in_process_when_keeper_params_available(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When an in-process Commander session exists, never shell out."""

    def _explode(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("subprocess invoked despite in-process session available")

    monkeypatch.setattr(subprocess, "run", _explode)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins.transport.subprocess.run",
        _explode,
    )

    fake_cmd_cls = _install_fake_enterprise_info_command(monkeypatch)
    provider = _make_provider(monkeypatch)
    sentinel_params = types.SimpleNamespace(enterprise={"nodes": [], "users": []})
    provider._keeper_params = sentinel_params

    out = provider._run_enterprise_info_cmd(
        ["enterprise-info", "-n", "-v", "--format", "json"],
        command="enterprise-info -n -v --format json",
    )

    assert out == '[{"node_id": 1, "name": "RootCo"}]'
    assert len(fake_cmd_cls.invocations) == 1
    assert fake_cmd_cls.invocations[0]["params"] is sentinel_params


def test_discover_enterprise_falls_back_to_subprocess_when_no_in_process(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No helper, no env creds, no cached params → keep legacy subprocess path."""
    _clear_in_process_env(monkeypatch)

    captured: dict[str, Any] = {}

    def _fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured["cmd"] = list(cmd)
        captured["kwargs"] = kwargs
        return subprocess.CompletedProcess(cmd, 0, stdout="[]", stderr="")

    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins.transport.subprocess.run",
        _fake_run,
    )

    provider = _make_provider(monkeypatch)
    assert provider._keeper_params is None

    out = provider._run_enterprise_info_cmd(
        ["enterprise-info", "-n", "-v", "--format", "json"],
        command="enterprise-info -n -v --format json",
    )

    assert out == "[]"
    assert captured["cmd"][1:] == ["--", "enterprise-info", "-n", "-v", "--format", "json"]


def test_enterprise_info_in_process_handles_format_json(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """In-process routing must surface argv flags as kwargs the real command expects.

    ``EnterpriseInfoCommand.execute`` branches on ``nodes`` / ``users`` /
    ``teams`` / ``roles`` booleans (from ``-n`` / ``-u`` / ``-t`` / ``-r``)
    and emits ``dump_report_data(..., fmt=kwargs.get('format'))``. The
    JSON list output that ``discover_enterprise`` parses only appears
    when ``format='json'`` reaches the command. This test runs each
    argv shape ``discover_enterprise`` actually sends and asserts the
    parsed kwargs match the subprocess argv intent.
    """
    fake_cmd_cls = _install_fake_enterprise_info_command(monkeypatch)
    monkeypatch.setattr(
        subprocess, "run", lambda *_a, **_k: pytest.fail("subprocess should not run")
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins.transport.subprocess.run",
        lambda *_a, **_k: pytest.fail("subprocess should not run"),
    )

    provider = _make_provider(monkeypatch)
    provider._keeper_params = types.SimpleNamespace(enterprise={})

    argv_table: list[tuple[list[str], dict[str, Any]]] = [
        (
            ["enterprise-info", "-n", "-v", "--format", "json"],
            {"nodes": True, "verbose": True, "format": "json"},
        ),
        (
            ["enterprise-info", "-u", "-v", "--format", "json"],
            {"users": True, "verbose": True, "format": "json"},
        ),
        (
            [
                "enterprise-info",
                "-r",
                "-v",
                "--format",
                "json",
                "--columns",
                "visible_below,default_role,admin,node,user_count,users,team_count,teams",
            ],
            {
                "roles": True,
                "verbose": True,
                "format": "json",
                "columns": "visible_below,default_role,admin,node,user_count,users,team_count,teams",
            },
        ),
        (
            [
                "enterprise-info",
                "-t",
                "-v",
                "--format",
                "json",
                "--columns",
                "restricts,node,user_count,users,role_count,roles",
            ],
            {
                "teams": True,
                "verbose": True,
                "format": "json",
                "columns": "restricts,node,user_count,users,role_count,roles",
            },
        ),
    ]

    for argv, expected_subset in argv_table:
        fake_cmd_cls.invocations = []
        out = provider._run_enterprise_info_cmd(argv, command=" ".join(argv))
        assert out == '[{"node_id": 1, "name": "RootCo"}]'
        assert len(fake_cmd_cls.invocations) == 1
        kwargs = fake_cmd_cls.invocations[0]["kwargs"]
        for key, value in expected_subset.items():
            assert kwargs.get(key) == value, (argv, key, kwargs.get(key), value)
