"""Unit tests for keeper batch report runner (subprocess + session retry)."""

from __future__ import annotations

import contextlib
import importlib
import json
import os
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch  # noqa: F401 - audit F4 required import

import pytest

from keeper_manifest.core.errors import CapabilityError

_REPO = Path(__file__).resolve().parents[2]


def _load_runner_without_eager_cli() -> None:
    """Ensure ``keeper_manifest.cli._report.runner`` is imported with intact package bindings."""
    if "keeper_manifest.cli" in sys.modules and hasattr(sys.modules["keeper_manifest.cli"], "main"):
        return
    importlib.import_module("keeper_manifest.cli._report.runner")


_load_runner_without_eager_cli()

from keeper_manifest.cli._report.runner import (  # noqa: E402
    _is_retryable_keeper_session_text,
    run_keeper_batch,
)


@contextlib.contextmanager
def _patch_keeper_bin(path: str | None) -> Iterator[None]:
    """Patch safe executable lookup (and UserCommandExec audit when present) for unit tests."""
    with contextlib.ExitStack() as stack:
        if path is None:
            stack.enter_context(
                patch(
                    "keeper_manifest.cli._report.runner.resolve_safe_keeper_executable",
                    side_effect=FileNotFoundError("not found"),
                )
            )
            yield
            return
        stack.enter_context(
            patch(
                "keeper_manifest.cli._report.runner.resolve_safe_keeper_executable",
                return_value=path,
            )
        )
        stack.enter_context(
            patch(
                "keeper_manifest.core.boundaries.exec.UserCommandExec.resolve_and_audit",
                side_effect=lambda argv, *, cwd=None, search_path=None: SimpleNamespace(
                    executable=argv[0],
                    args=tuple(argv[1:]),
                    cwd=str(cwd) if cwd is not None else None,
                ),
            )
        )
        stack.enter_context(
            patch(
                "keeper_manifest.core.boundaries.exec.UserCommandExec.run",
                side_effect=lambda cmd, *, env, stdin=None, stdout=None, stderr=None, timeout=None: (
                    __import__(
                        "keeper_manifest.cli._report.runner", fromlist=["subprocess"]
                    ).subprocess.run(
                        [cmd.executable, *cmd.args],
                        cwd=cmd.cwd,
                        env=env,
                        shell=False,
                        stdin=stdin,
                        stdout=stdout,
                        stderr=stderr,
                        timeout=timeout,
                        check=False,
                    )
                ),
            )
        )
        yield


def test_run_keeper_batch_raises_when_keeper_not_on_path() -> None:
    with _patch_keeper_bin(None):
        with pytest.raises(CapabilityError, match="keeper CLI not found.*on PATH"):
            run_keeper_batch(["foo"], keeper_bin=None, config_file=None, password=None)


def test_run_keeper_batch_happy_path_returns_stripped_stdout() -> None:
    cp = subprocess.CompletedProcess(args=[], returncode=0, stdout="  out  \n", stderr="")
    with _patch_keeper_bin("/bin/keeper"):
        with patch("keeper_manifest.cli._report.runner.subprocess.run", return_value=cp) as m_run:
            out = run_keeper_batch(["x"], keeper_bin=None, config_file=None, password=None)
    assert out == "out"
    assert m_run.call_count == 1
    assert m_run.call_args.kwargs["cwd"]
    assert not Path(m_run.call_args.kwargs["cwd"]).exists()


def test_run_keeper_batch_adds_config_flag_when_config_file_set(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("KEEPER_CONFIG", raising=False)
    cp = subprocess.CompletedProcess(args=[], returncode=0, stdout="ok", stderr="")
    with _patch_keeper_bin("/usr/bin/keeper"):
        with patch("keeper_manifest.cli._report.runner.subprocess.run", return_value=cp) as m:
            run_keeper_batch(
                ["p"],
                keeper_bin=None,
                config_file="/path/cfg.json",
                password=None,
            )
    cmd = m.call_args[0][0]
    assert cmd[:4] == [
        os.path.abspath("/usr/bin/keeper"),
        "--batch-mode",
        "--config",
        os.path.abspath("/path/cfg.json"),
    ]


def test_run_keeper_batch_adds_config_from_keeper_config_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("KEEPER_CONFIG", "/env/keeper.json")
    cp = subprocess.CompletedProcess(args=[], returncode=0, stdout="ok", stderr="")
    with _patch_keeper_bin("/k/keeper"):
        with patch("keeper_manifest.cli._report.runner.subprocess.run", return_value=cp) as m:
            run_keeper_batch(["p"], keeper_bin=None, config_file=None, password=None)
    cmd = m.call_args[0][0]
    assert "--config" in cmd
    assert os.path.abspath("/env/keeper.json") in cmd


@pytest.mark.parametrize(
    ("password_kw", "env_pwd", "expected"),
    [
        ("direct", None, "direct"),
        (None, "fromenv", "fromenv"),
    ],
)
def test_run_keeper_batch_injects_keeper_password_into_subprocess_env(
    monkeypatch: pytest.MonkeyPatch,
    password_kw: str | None,
    env_pwd: str | None,
    expected: str,
) -> None:
    monkeypatch.delenv("KEEPER_PASSWORD", raising=False)
    if env_pwd:
        monkeypatch.setenv("KEEPER_PASSWORD", env_pwd)
    cp = subprocess.CompletedProcess(args=[], returncode=0, stdout="ok", stderr="")
    with _patch_keeper_bin("/k/keeper"):
        with patch("keeper_manifest.cli._report.runner.subprocess.run", return_value=cp) as m:
            run_keeper_batch(
                ["p"],
                keeper_bin=None,
                config_file=None,
                password=password_kw,
            )
    env_passed = m.call_args[1]["env"]
    assert env_passed["KEEPER_PASSWORD"] == expected


def test_run_keeper_batch_session_expired_retry_then_success() -> None:
    first = subprocess.CompletedProcess(
        args=[], returncode=1, stdout="", stderr="session_token_expired"
    )
    second = subprocess.CompletedProcess(args=[], returncode=0, stdout="  ok  \n", stderr="")
    with _patch_keeper_bin("/k/keeper"):
        with patch(
            "keeper_manifest.cli._report.runner.subprocess.run",
            side_effect=[first, second],
        ) as m:
            out = run_keeper_batch(["r"], keeper_bin=None, config_file=None, password=None)
    assert out == "ok"
    assert m.call_count == 2


def test_run_keeper_batch_session_expired_retry_exhausted_raises() -> None:
    fail1 = subprocess.CompletedProcess(
        args=[], returncode=1, stdout="", stderr="session_token_expired"
    )
    fail2 = subprocess.CompletedProcess(args=[], returncode=1, stdout="out2", stderr="err2")
    with _patch_keeper_bin("/k/keeper"):
        with patch(
            "keeper_manifest.cli._report.runner.subprocess.run",
            side_effect=[fail1, fail2],
        ) as m:
            with pytest.raises(CapabilityError) as ei:
                run_keeper_batch(["r"], keeper_bin=None, config_file=None, password=None)
    assert m.call_count == 2
    assert ei.value.context["stdout"] == "out2"
    assert ei.value.context["stderr"] == "err2"


def test_run_keeper_batch_non_retryable_rc_fails_without_second_attempt() -> None:
    bad = subprocess.CompletedProcess(args=[], returncode=2, stdout="", stderr="some other failure")
    with _patch_keeper_bin("/k/keeper"):
        with patch("keeper_manifest.cli._report.runner.subprocess.run", return_value=bad) as m:
            with pytest.raises(CapabilityError, match=r"failed \(rc=2\)"):
                run_keeper_batch(["r"], keeper_bin=None, config_file=None, password=None)
    assert m.call_count == 1


def test_is_retryable_keeper_session_text_true_code() -> None:
    assert _is_retryable_keeper_session_text(None, "session_token_expired")


def test_is_retryable_keeper_session_text_true_phrase() -> None:
    assert _is_retryable_keeper_session_text("Session Token has expired", None)


def test_is_retryable_keeper_session_text_false() -> None:
    assert not _is_retryable_keeper_session_text("ok", "connection reset")


def test_run_keeper_passthrough_returns_completed_process() -> None:
    """run_keeper_passthrough must return CompletedProcess with non-zero exit intact."""
    import subprocess as sp

    from keeper_manifest.cli._report.runner import run_keeper_passthrough

    ok = sp.CompletedProcess(args=[], returncode=3, stdout="some output", stderr="")
    with _patch_keeper_bin("/usr/bin/keeper"):
        with patch("keeper_manifest.cli._report.runner.subprocess.run", return_value=ok):
            result = run_keeper_passthrough(
                ["list"], keeper_bin=None, config_file=None, password=None
            )
    assert result.returncode == 3
    assert result.stdout == "some output"


def test_run_keeper_passthrough_raises_when_keeper_missing() -> None:
    """run_keeper_passthrough raises CapabilityError when keeper not on PATH."""
    from keeper_manifest.cli._report.runner import run_keeper_passthrough

    with _patch_keeper_bin(None):
        with pytest.raises(CapabilityError, match="not found.*on PATH"):
            run_keeper_passthrough(["r"], keeper_bin=None, config_file=None, password=None)


# ---------------------------------------------------------------------------
# Slice 3D (KM-21 / KM-22): Reusable in-process session seam & bounded metrics
# ---------------------------------------------------------------------------


def _build_enterprise_payload(*, role_prefix: str = "Role") -> dict[str, Any]:
    return {
        "enterprise_name": f"{role_prefix} Corp",
        "user_managed_nodes": [100, 200],
        "user_root_nodes": [100],
        "nodes": [
            {"node_id": 100, "parent_id": 0, "data": {"displayname": "Root"}},
            {"node_id": 200, "parent_id": 100, "data": {"displayname": "Leaf"}},
        ],
        "users": [
            {
                "enterprise_user_id": 1,
                "node_id": 100,
                "username": "admin@acme.example",
                "data": {"displayname": "Admin"},
                "status": "active",
                "lock": 0,
                "tfa_enabled": True,
                "transfer_acceptance_status": 0,
            }
        ],
        "roles": [
            {
                "role_id": 10,
                "node_id": 100,
                "data": {"displayname": f"{role_prefix}-10"},
                "visible_below": True,
                "new_user_inherit": False,
            },
            {
                "role_id": 20,
                "node_id": 200,
                "data": {"displayname": f"{role_prefix}-20"},
                "visible_below": False,
                "new_user_inherit": True,
            },
        ],
        "teams": [
            {
                "team_uid": "TeamUidAbc123456789012",
                "node_id": 100,
                "name": "SecOps",
                "restrict_sharing": False,
                "restrict_edit": False,
                "restrict_view": False,
            }
        ],
        "role_users": [{"role_id": 10, "enterprise_user_id": 1}],
        "role_teams": [{"role_id": 20, "team_uid": "TeamUidAbc123456789012"}],
        "managed_nodes": [{"role_id": 10, "managed_node_id": 100, "cascade_node_management": True}],
        "role_privileges": [{"role_id": 10, "managed_node_id": 100, "privilege": "MANAGE_NODES"}],
        "role_enforcements": [
            {"role_id": 10, "enforcements": {"master_password_minimum_length": 14}},
            {
                "role_id": 20,
                "enforcements": {
                    "require_two_factor": True,
                    "master_password_minimum_length": 16,
                },
            },
        ],
    }


def test_km22_report_runner_reusable_in_process_session_executes_real_sdk_without_subprocess(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keepercommander import api as kc_api

    import keeper_manifest._obs as obs
    from keeper_manifest.cli._report import runner as runner_mod

    session_cm = getattr(runner_mod, "keeper_report_session", None)
    assert callable(session_cm), "runner must expose reusable keeper_report_session(...) seam"
    telemetry_scope = getattr(obs, "telemetry_scope")

    query_calls: list[str] = []

    def fake_query_enterprise(params: Any, *_a: object, **_kw: object) -> None:
        token = str(getattr(params, "session_token", ""))
        query_calls.append(token)
        prefix = "TenantA" if token == "tok-runner-a" else "TenantB"
        params.enterprise = _build_enterprise_payload(role_prefix=prefix)

    monkeypatch.setattr(kc_api, "query_enterprise", fake_query_enterprise)
    monkeypatch.setattr(
        runner_mod,
        "resolve_safe_keeper_executable",
        lambda _b: (_ for _ in ()).throw(FileNotFoundError("not found")),
    )
    monkeypatch.setattr(
        runner_mod.subprocess,
        "run",
        lambda *_a, **_kw: (_ for _ in ()).throw(
            AssertionError("in-process report session must not spawn subprocesses")
        ),
    )

    params_a = SimpleNamespace(
        user="admin-a@acme.example",
        session_token="tok-runner-a",
        enforcements={},
        record_type_cache={},
        enterprise=None,
    )

    with telemetry_scope() as tel, session_cm(params_a):
        list_out = run_keeper_batch(
            ["enterprise-info", "-r", "-v", "--format", "json", "--columns", "role_id,name,node"],
            keeper_bin=None,
            config_file=None,
            password=None,
        )
        batch_out = run_keeper_batch(
            ["enterprise-role", "10", "20", "--format", "json"],
            keeper_bin=None,
            config_file=None,
            password=None,
        )
        single_out = run_keeper_batch(
            ["enterprise-role", "10", "--format", "json"],
            keeper_bin=None,
            config_file=None,
            password=None,
        )
        snap = tel.snapshot()

    parsed_list = json.loads(runner_mod.extract_json_array_stdout(list_out))
    assert [row["name"] for row in parsed_list] == ["TenantA-10", "TenantA-20"]

    parsed_batch = json.loads(batch_out)
    assert isinstance(parsed_batch, list) and len(parsed_batch) == 2
    assert {row["role_id"] for row in parsed_batch} == {10, 20}

    parsed_single = json.loads(single_out)
    assert isinstance(parsed_single, dict) and parsed_single["role_id"] == 10

    assert query_calls == ["tok-runner-a"]
    assert snap["counters"]["commander_in_process_calls"] == 3
    assert snap["counters"].get("commander_subprocess_calls", 0) == 0
    assert snap["counters"]["enterprise_queries_executed"] == 1

    # Context switch to a distinct tenant/session must never reuse Tenant A's hydration.
    params_b = SimpleNamespace(
        user="admin-b@acme.example",
        session_token="tok-runner-b",
        enforcements={},
        record_type_cache={},
        enterprise=None,
    )
    with session_cm(params_b):
        list_b = run_keeper_batch(
            ["enterprise-info", "-r", "-v", "--format", "json", "--columns", "role_id,name,node"],
            keeper_bin=None,
            config_file=None,
            password=None,
        )
    parsed_b = json.loads(runner_mod.extract_json_array_stdout(list_b))
    assert [row["name"] for row in parsed_b] == ["TenantB-10", "TenantB-20"]
    assert query_calls == ["tok-runner-a", "tok-runner-b"]


def test_km22_report_runner_in_process_fallback_and_redacted_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keepercommander import api as kc_api

    from keeper_manifest.cli._report import runner as runner_mod

    session_cm = getattr(runner_mod, "keeper_report_session", None)
    assert callable(session_cm), "runner must expose reusable keeper_report_session(...) seam"

    params = SimpleNamespace(
        user="admin@acme.example",
        session_token="tok-runner-fallback",
        enforcements={},
        record_type_cache={},
        enterprise=_build_enterprise_payload(),
    )

    # Unsupported command inside an active report session falls back cleanly to subprocess.
    cp = subprocess.CompletedProcess(args=[], returncode=0, stdout='[{"event":"ok"}]', stderr="")
    monkeypatch.setattr(runner_mod, "resolve_safe_keeper_executable", lambda _b: "/usr/bin/keeper")
    monkeypatch.setattr(
        runner_mod.km_exec.UserCommandExec,
        "resolve_and_audit",
        lambda argv, *, cwd=None, search_path=None: SimpleNamespace(
            executable=argv[0],
            args=tuple(argv[1:]),
            cwd=str(cwd) if cwd is not None else None,
        ),
    )
    monkeypatch.setattr(
        runner_mod.km_exec.UserCommandExec,
        "run",
        lambda cmd, *, env, stdin=None, stdout=None, stderr=None, timeout=None: (
            runner_mod.subprocess.run(
                [cmd.executable, *cmd.args],
                cwd=cmd.cwd,
                env=env,
                shell=False,
                stdin=stdin,
                stdout=stdout,
                stderr=stderr,
                timeout=timeout,
                check=False,
            )
        ),
    )
    with patch("keeper_manifest.cli._report.runner.subprocess.run", return_value=cp) as m_sub:
        with session_cm(params):
            out = run_keeper_batch(
                ["audit-report", "--report-type", "raw", "--format", "json"],
                keeper_bin=None,
                config_file=None,
                password=None,
            )
    assert out == '[{"event":"ok"}]'
    assert m_sub.call_count == 1

    # In-process exception carrying a secret canary must wrap into a redacted CapabilityError.
    secret_canary = "InProcReportCanarySecret99!"  # pragma: allowlist secret
    cold_params = SimpleNamespace(
        user="admin@acme.example",
        session_token="tok-runner-err",
        enforcements={},
        record_type_cache={},
        enterprise=None,
    )
    monkeypatch.setattr(
        kc_api,
        "query_enterprise",
        lambda *_a, **_kw: (_ for _ in ()).throw(
            RuntimeError(f"auth failed for password={secret_canary}")
        ),
    )
    with session_cm(cold_params):
        with pytest.raises(CapabilityError) as exc_info:
            run_keeper_batch(
                ["enterprise-info", "-r", "-v", "--format", "json"],
                keeper_bin=None,
                config_file=None,
                password=secret_canary,
            )
    assert secret_canary not in str(exc_info.value)
    assert secret_canary not in repr(exc_info.value.context)


def test_km21_run_bounded_enforces_5mib_cap_and_records_truncation_telemetry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import keeper_manifest._obs as obs
    from keeper_manifest.cli._report import runner as runner_mod

    assert runner_mod._MAX_KEEPER_OUTPUT_BYTES == 5 * 1024 * 1024
    telemetry_scope = getattr(obs, "telemetry_scope")

    monkeypatch.setattr(runner_mod, "_MAX_KEEPER_OUTPUT_BYTES", 64)

    def fake_spool_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        import os

        os.write(kwargs["stdout"], b"A" * 120)
        os.write(kwargs["stderr"], b"B" * 20)
        return subprocess.CompletedProcess(cmd, 0, None, None)

    monkeypatch.setattr(runner_mod.subprocess, "run", fake_spool_run)

    with _patch_keeper_bin("/usr/bin/keeper"), telemetry_scope() as tel:
        cp = runner_mod._run_bounded(["keeper", "list"], timeout=10, env={})
        snap = tel.snapshot()

    assert cp.returncode == 0
    assert cp.stdout == "A" * 64
    assert cp.stderr == "B" * 20
    assert snap["counters"]["output_truncated_count"] >= 1
    assert snap["counters"]["stdout_bytes"] >= 64
    assert snap["counters"]["stderr_bytes"] == 20


def test_km21_run_keeper_batch_records_retry_duration_and_redacted_error_telemetry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import keeper_manifest._obs as obs
    from keeper_manifest.cli._report import runner as runner_mod

    telemetry_scope = getattr(obs, "telemetry_scope")

    first = subprocess.CompletedProcess(
        args=[], returncode=1, stdout="", stderr="session_token_expired"
    )
    second = subprocess.CompletedProcess(args=[], returncode=0, stdout='[{"ok":1}]', stderr="")

    monkeypatch.setattr(runner_mod, "resolve_safe_keeper_executable", lambda _b: "/usr/bin/keeper")
    monkeypatch.setattr(
        runner_mod.km_exec.UserCommandExec,
        "resolve_and_audit",
        lambda argv, *, cwd=None, search_path=None: SimpleNamespace(
            executable=argv[0],
            args=tuple(argv[1:]),
            cwd=str(cwd) if cwd is not None else None,
        ),
    )
    monkeypatch.setattr(
        runner_mod.km_exec.UserCommandExec,
        "run",
        lambda cmd, *, env, stdin=None, stdout=None, stderr=None, timeout=None: (
            runner_mod.subprocess.run(
                [cmd.executable, *cmd.args],
                cwd=cmd.cwd,
                env=env,
                shell=False,
                stdin=stdin,
                stdout=stdout,
                stderr=stderr,
                timeout=timeout,
                check=False,
            )
        ),
    )
    with patch(
        "keeper_manifest.cli._report.runner.subprocess.run",
        side_effect=[first, second],
    ):
        with telemetry_scope() as tel:
            out = run_keeper_batch(
                ["enterprise-info", "-r", "--format", "json"],
                keeper_bin=None,
                config_file=None,
                password=None,
            )
            snap = tel.snapshot()

    assert out == '[{"ok":1}]'
    assert snap["counters"]["commander_subprocess_calls"] == 2
    assert snap["counters"]["commander_retries"] == 1
    assert snap["stages"]

    secret_pwd = "BatchTelemetrySecretPwd88!"  # pragma: allowlist secret
    fail_cp = subprocess.CompletedProcess(
        args=[], returncode=2, stdout="", stderr=f"fatal: {secret_pwd}"
    )
    with patch("keeper_manifest.cli._report.runner.subprocess.run", return_value=fail_cp):
        with telemetry_scope() as tel_err:
            with pytest.raises(CapabilityError) as exc_info:
                run_keeper_batch(
                    ["enterprise-info", "-r", "--format", "json"],
                    keeper_bin=None,
                    config_file=None,
                    password=secret_pwd,
                )
            err_snap = tel_err.snapshot()

    assert secret_pwd not in str(exc_info.value)
    assert secret_pwd not in repr(exc_info.value.context)
    assert secret_pwd not in json.dumps(err_snap)
    assert err_snap["counters"]["errors_count"] >= 1


def test_km22_report_runner_rehydrates_on_mutated_params_across_sessions_and_hashes_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Mutating mc_enterprise_id, user, server, or session_token across sessions forces re-hydration."""
    from keepercommander import api as kc_api

    from keeper_manifest.cli._report import runner as runner_mod

    observed_queries: list[tuple[str, str, str, str]] = []

    def fake_query_enterprise(params: Any, *_a: object, **_kw: object) -> None:
        mc_id = str(getattr(params, "mc_enterprise_id", "") or "")
        user = str(getattr(params, "user", "") or "")
        server = str(getattr(params, "server", "") or "")
        tok = getattr(params, "session_token", b"")
        tok_label = tok.decode("ascii") if isinstance(tok, bytes) else str(tok)
        observed_queries.append((mc_id, user, server, tok_label))
        label = f"MC{mc_id or 'root'}-{user.split('@')[0]}-{server.split('.')[0]}-{tok_label[-2:]}"
        params.enterprise = _build_enterprise_payload(role_prefix=label)

    monkeypatch.setattr(kc_api, "query_enterprise", fake_query_enterprise)
    monkeypatch.setattr(
        runner_mod,
        "resolve_safe_keeper_executable",
        lambda _b: (_ for _ in ()).throw(FileNotFoundError("not found")),
    )

    raw_secret_token = "tok-secret-session-alpha-01"  # pragma: allowlist secret
    params = SimpleNamespace(
        user="msp@acme.example",
        server="keepersecurity.com",
        enterprise_id="ENT_ROOT",
        mc_enterprise_id=1001,
        session_token=raw_secret_token,
        enforcements={},
        record_type_cache={},
        enterprise=None,
    )

    # Raw session_token must never appear in _session_context_key tuple elements.
    key_repr = repr(runner_mod._session_context_key(params))
    assert raw_secret_token not in key_repr

    def _fetch_first_role_name() -> str:
        raw_out = run_keeper_batch(
            ["enterprise-info", "-r", "-v", "--format", "json", "--columns", "role_id,name,node"],
            keeper_bin=None,
            config_file=None,
            password=None,
        )
        rows = json.loads(runner_mod.extract_json_array_stdout(raw_out))
        return str(rows[0]["name"])

    # Session 1: initial hydration for MC 1001.
    with runner_mod.keeper_report_session(params):
        assert _fetch_first_role_name() == "MC1001-msp-keepersecurity-01-10"
    assert len(observed_queries) == 1

    # Session 2: unchanged params across a new keeper_report_session coalesces query_enterprise.
    with runner_mod.keeper_report_session(params):
        assert _fetch_first_role_name() == "MC1001-msp-keepersecurity-01-10"
    assert len(observed_queries) == 1

    # Session 3: mutating mc_enterprise_id in-place on reused params MUST re-run query_enterprise.
    params.mc_enterprise_id = 2002
    with runner_mod.keeper_report_session(params):
        assert _fetch_first_role_name() == "MC2002-msp-keepersecurity-01-10"
    assert len(observed_queries) == 2

    # Session 4: mutating user in-place forces re-hydration.
    params.user = "auditor@acme.example"
    with runner_mod.keeper_report_session(params):
        assert _fetch_first_role_name() == "MC2002-auditor-keepersecurity-01-10"
    assert len(observed_queries) == 3

    # Session 5: mutating server in-place forces re-hydration.
    params.server = "keepersecurity.eu"
    with runner_mod.keeper_report_session(params):
        assert _fetch_first_role_name() == "MC2002-auditor-keepersecurity-01-10"
    assert len(observed_queries) == 4

    # Session 6: mutating session_token to bytes in-place forces re-hydration with hashed key.
    raw_bytes_token = b"tok-secret-session-bravo-02"
    params.session_token = raw_bytes_token
    assert "tok-secret-session-bravo-02" not in repr(runner_mod._session_context_key(params))
    with runner_mod.keeper_report_session(params):
        assert _fetch_first_role_name() == "MC2002-auditor-keepersecurity-02-10"
    assert len(observed_queries) == 5


def test_km22_report_runner_real_sdk_fail_closed_rollback_on_page2_and_keys_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Real KeeperParams + _EnterpriseLoader rollback partial/{} state on 429/503 and retry cleanly."""
    from keepercommander import api as kc_api
    from keepercommander import crypto, utils
    from keepercommander.params import KeeperParams
    from keepercommander.proto import enterprise_pb2 as pb

    from keeper_manifest.cli._report import role_report
    from keeper_manifest.cli._report import runner as runner_mod

    data_key = b"A" * 32
    tree_key = b"1" * 32
    node_id = (1001 << 32) | 2
    fail_page2 = [True]
    fail_keys = [True]

    def _enc(obj: dict[str, Any], key: bytes) -> str:
        return str(utils.base64_url_encode(crypto.encrypt_aes_v1(json.dumps(obj).encode(), key)))

    def _mk_keys_resp(key: bytes) -> Any:
        rs = pb.GetEnterpriseDataKeysResponse()
        rs.treeKey.treeKey = utils.base64_url_encode(crypto.encrypt_aes_v1(key, data_key))
        rs.treeKey.keyTypeId = pb.ENCRYPTED_BY_DATA_KEY
        return rs

    def _mk_node(nid: int, name: str, key: bytes) -> bytes:
        return bytes(
            pb.Node(nodeId=nid, encryptedData=_enc({"displayname": name}, key)).SerializeToString()
        )

    def _mk_role(rid: int, nid: int, name: str, key: bytes) -> bytes:
        return bytes(
            pb.Role(
                roleId=rid,
                nodeId=nid,
                visibleBelow=True,
                keyType="encrypted_by_data_key",
                encryptedData=_enc({"displayname": name}, key),
            ).SerializeToString()
        )

    def _new_params(token: str) -> Any:
        p: Any = KeeperParams()
        p.user = "m@x.test"
        p.server = "k.test"
        p.session_token = token
        p.data_key = data_key
        p.mc_enterprise_id = 1001
        p.forbid_rsa = True
        return p

    monkeypatch.setattr(
        runner_mod,
        "resolve_safe_keeper_executable",
        lambda _b: (_ for _ in ()).throw(FileNotFoundError("not found")),
    )

    # (a) Page 1 writes NODES, Page 2 raises 429 -> must raise CapabilityError, rollback, and retry cleanly.
    page_calls: list[str] = []

    def _rest_page2_throttle(_p: Any, rq: Any, endpoint: str, **_kw: Any) -> Any:
        page_calls.append(endpoint)
        if endpoint.endswith("_keys"):
            return _mk_keys_resp(tree_key)
        if not getattr(rq, "continuationToken", b""):
            rs = pb.EnterpriseDataResponse(
                cacheStatus=pb.CLEAR, hasMore=True, continuationToken=b"p2"
            )
            rs.generalData.enterpriseName = "EntPage"
            d = rs.data.add()
            d.entity = pb.NODES
            d.data.append(_mk_node(node_id, "Root", tree_key))
            return rs
        if fail_page2[0]:
            raise RuntimeError("429 page2 throttled")
        rs2 = pb.EnterpriseDataResponse(hasMore=False)
        d2 = rs2.data.add()
        d2.entity = pb.ROLES
        d2.data.append(_mk_role(501, node_id, "Admin", tree_key))
        return rs2

    p_page = _new_params("tok-real-page2")
    with patch.object(kc_api, "communicate_rest", _rest_page2_throttle):
        with runner_mod.keeper_report_session(p_page):
            with pytest.raises(CapabilityError, match="429 page2 throttled"):
                role_report.run_role_report(quiet=False, sanitize_uids=False)
        assert p_page.enterprise is None
        assert p_page.enterprise_loader is None
        assert runner_mod._get_bound_enterprise_ctx_key(p_page) is None

        fail_page2[0] = False
        calls_before_retry = len(page_calls)
        with runner_mod.keeper_report_session(p_page):
            recovered = role_report.run_role_report(quiet=False, sanitize_uids=False)["rows"]
        assert len(page_calls) > calls_before_retry
        assert [(r["role_id"], r["name"]) for r in recovered] == [(501, "Admin")]

    # (b) 503 on get_enterprise_data_keys leaves {} during load -> rollback & clean retry (+ pre-existing {} unhydrated).
    def _rest_keys_503(_p: Any, _rq: Any, endpoint: str, **_kw: Any) -> Any:
        if endpoint.endswith("_keys"):
            if fail_keys[0]:
                fail_keys[0] = False
                raise RuntimeError("503 keys unavailable")
            return _mk_keys_resp(tree_key)
        rs = pb.EnterpriseDataResponse(cacheStatus=pb.CLEAR)
        rs.generalData.enterpriseName = "EntKeys"
        dn = rs.data.add()
        dn.entity = pb.NODES
        dn.data.append(_mk_node(node_id, "Root", tree_key))
        dr = rs.data.add()
        dr.entity = pb.ROLES
        dr.data.append(_mk_role(701, node_id, "Ok", tree_key))
        return rs

    p_keys = _new_params("tok-real-keys")
    with patch.object(kc_api, "communicate_rest", _rest_keys_503):
        with runner_mod.keeper_report_session(p_keys):
            with pytest.raises(CapabilityError, match="503 keys unavailable"):
                role_report.run_role_report(quiet=False, sanitize_uids=False)
        assert p_keys.enterprise is None
        assert p_keys.enterprise_loader is None

        with runner_mod.keeper_report_session(p_keys):
            keys_rows = role_report.run_role_report(quiet=False, sanitize_uids=False)["rows"]
        assert [(r["role_id"], r["name"]) for r in keys_rows] == [(701, "Ok")]

        # External empty dict {} on fresh params must also be treated as unhydrated.
        p_empty = _new_params("tok-empty-dict")
        p_empty.enterprise = {}
        with runner_mod.keeper_report_session(p_empty):
            empty_recovered = role_report.run_role_report(quiet=False, sanitize_uids=False)["rows"]
        assert [(r["role_id"], r["name"]) for r in empty_recovered] == [(701, "Ok")]


def test_km22_report_runner_real_loader_tree_key_reset_on_inplace_and_cross_lane_mc_switch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """In-place MC switch across/within keeper_report_session & _shared resets _EnterpriseLoader tree_key."""
    from keepercommander import api as kc_api
    from keepercommander import crypto, utils
    from keepercommander.params import KeeperParams
    from keepercommander.proto import enterprise_pb2 as pb

    from keeper_manifest.cli._report import role_report
    from keeper_manifest.cli._report import runner as runner_mod
    from keeper_manifest.providers._commander_mixins import _shared

    data_key = b"A" * 32
    tk_a = b"1" * 32
    tk_b = b"2" * 32
    nid_a = (1001 << 32) | 2
    nid_b = (2002 << 32) | 2

    def _enc(obj: dict[str, Any], key: bytes) -> str:
        return str(utils.base64_url_encode(crypto.encrypt_aes_v1(json.dumps(obj).encode(), key)))

    def _rest_mc(p: Any, _rq: Any, endpoint: str, **_kw: Any) -> Any:
        is_b = str(getattr(p, "mc_enterprise_id", "")) == "2002"
        tk, nid = (tk_b, nid_b) if is_b else (tk_a, nid_a)
        if endpoint.endswith("_keys"):
            rs_k = pb.GetEnterpriseDataKeysResponse()
            rs_k.treeKey.treeKey = utils.base64_url_encode(crypto.encrypt_aes_v1(tk, data_key))
            rs_k.treeKey.keyTypeId = pb.ENCRYPTED_BY_DATA_KEY
            return rs_k
        rs = pb.EnterpriseDataResponse(cacheStatus=pb.CLEAR)
        rs.generalData.enterpriseName = "TenantB" if is_b else "TenantA"
        dn = rs.data.add()
        dn.entity = pb.NODES
        dn.data.append(
            pb.Node(nodeId=nid, encryptedData=_enc({"displayname": "Root"}, tk)).SerializeToString()
        )
        dr = rs.data.add()
        dr.entity = pb.ROLES
        dr.data.append(
            pb.Role(
                roleId=802 if is_b else 801,
                nodeId=nid,
                visibleBelow=True,
                keyType="encrypted_by_data_key",
                encryptedData=_enc({"displayname": "RoleB" if is_b else "RoleA"}, tk),
            ).SerializeToString()
        )
        return rs

    monkeypatch.setattr(
        runner_mod,
        "resolve_safe_keeper_executable",
        lambda _b: (_ for _ in ()).throw(FileNotFoundError("not found")),
    )

    # 1. Within & across keeper_report_session: 1001 -> 2002 -> 1001 decrypts RoleA -> RoleB -> RoleA.
    p_runner: Any = KeeperParams()
    p_runner.user = "msp@x.test"
    p_runner.server = "k.test"
    p_runner.session_token = "tok-mc-runner"
    p_runner.data_key = data_key
    p_runner.mc_enterprise_id = 1001
    p_runner.forbid_rsa = True

    with patch.object(kc_api, "communicate_rest", _rest_mc):
        with runner_mod.keeper_report_session(p_runner):
            rows_a = role_report.run_role_report(quiet=False, sanitize_uids=False)["rows"]
            loader_a = p_runner.enterprise_loader
            p_runner.mc_enterprise_id = 2002
            rows_b = role_report.run_role_report(quiet=False, sanitize_uids=False)["rows"]
            loader_b = p_runner.enterprise_loader
        p_runner.mc_enterprise_id = 1001
        with runner_mod.keeper_report_session(p_runner):
            rows_a2 = role_report.run_role_report(quiet=False, sanitize_uids=False)["rows"]

        assert loader_a is not None and loader_b is not None and loader_a is not loader_b
        assert rows_a[0]["name"] == "RoleA"
        assert rows_b[0]["name"] == "RoleB"
        assert rows_a2[0]["name"] == "RoleA"

        # 2. Cross-lane switch: _shared (MC 1001) -> mutate 2002 -> keeper_report_session -> mutate 1001 -> _shared.
        p_cross: Any = KeeperParams()
        p_cross.user = "msp@x.test"
        p_cross.server = "k.test"
        p_cross.session_token = "tok-mc-cross"
        p_cross.data_key = data_key
        p_cross.mc_enterprise_id = 1001
        p_cross.forbid_rsa = True

        assert _shared._ensure_enterprise_session_queried(p_cross) is True
        assert p_cross.enterprise["roles"][0]["data"].get("displayname") == "RoleA"

        p_cross.mc_enterprise_id = 2002
        with runner_mod.keeper_report_session(p_cross):
            cross_b = role_report.run_role_report(quiet=False, sanitize_uids=False)["rows"]
        assert cross_b[0]["name"] == "RoleB"

        p_cross.mc_enterprise_id = 1001
        assert _shared._ensure_enterprise_session_queried(p_cross) is True
        assert p_cross.enterprise["roles"][0]["data"].get("displayname") == "RoleA"
