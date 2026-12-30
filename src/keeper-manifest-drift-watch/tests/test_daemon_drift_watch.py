"""Targeted unit tests for keeper_manifest_drift_watch.drift_watch (mocked I/O)."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

pytest.importorskip("keeper_manifest_drift_watch.drift_watch")
from keeper_manifest_drift_watch.drift_watch import (
    DriftResult,
    WatchConfig,
    _create_and_push_branch,
    _notify_servicenow,
    _notify_slack,
    _open_github_pr,
    _require_http_url,
    _run_keeper_manifest_plan,
    watch_loop,
)


def test_run_km_plan_malformed_json_sets_error() -> None:
    """Invalid JSON stdout must populate error (JSONDecodeError path)."""
    with patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0, stdout="{not-json", stderr="")
        result = _run_keeper_manifest_plan("manifest.yaml")
    assert not result.has_drift
    assert result.error is not None


def test_run_km_plan_unexpected_exit_sets_error() -> None:
    """Exit code outside 0 and 2 must short-circuit without parsing JSON."""
    with patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=3, stdout="{}", stderr="nope")
        result = _run_keeper_manifest_plan("manifest.yaml")
    assert not result.has_drift
    assert result.error is not None
    assert "3" in result.error


def test_run_km_plan_exit_zero_parses_summary() -> None:
    """Exit 0 with valid JSON must populate plan_summary and has_drift=False."""
    payload = {
        "schema": "keeper-plan-result.v1",
        "manifest_name": "m",
        "summary": {"create": 0, "update": 0, "delete": 0, "conflict": 0, "noop": 2},
        "warnings": [],
        "order": ["rec.1", "rec.2"],
        "changes": [
            {
                "kind": "noop",
                "uid_ref": "rec.1",
                "resource_type": "login",
                "title": "Rec 1",
                "keeper_uid": "uid1",
                "before": {},
                "after": {},
                "reason": None,
            },
            {
                "kind": "noop",
                "uid_ref": "rec.2",
                "resource_type": "login",
                "title": "Rec 2",
                "keeper_uid": "uid2",
                "before": {},
                "after": {},
                "reason": None,
            },
        ],
    }
    with patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0, stdout=json.dumps(payload), stderr="")
        result = _run_keeper_manifest_plan("m.yaml")
    assert result.error is None
    assert not result.has_drift
    assert result.plan_summary.get("noop") == 2


def test_run_km_plan_rejects_incomplete_summary_only_envelope() -> None:
    """KM-27: Partial {'summary': {'create': 0, 'noop': 2}} without canonical fields must error."""
    partial = {"summary": {"create": 0, "noop": 2}}
    for rc in (0, 2):
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=rc, stdout=json.dumps(partial), stderr="")
            result = _run_keeper_manifest_plan("m.yaml")
        assert not result.has_drift
        assert result.error is not None


def test_notify_slack_skips_without_webhook_url() -> None:
    drift = DriftResult(manifest_path="x.yaml", has_drift=True, plan_summary={})
    cfg = WatchConfig(manifest_paths=["x.yaml"])
    with patch("keeper_manifest.core.boundaries.net.safe_urlopen") as mock_open:
        _notify_slack(drift, cfg)
    mock_open.assert_not_called()


def test_notify_slack_success_posts_and_logs(caplog: pytest.LogCaptureFixture) -> None:
    """Successful webhook post must log info (happy path)."""
    import logging

    caplog.set_level(logging.INFO, logger="keeper_manifest_drift_watch.drift_watch")
    drift = DriftResult(
        manifest_path="x.yaml",
        has_drift=True,
        plan_summary={"create": 1},
    )
    cfg = WatchConfig(
        manifest_paths=["x.yaml"],
        slack_webhook_url="https://hooks.slack.com/fake",
        slack_channel="#alerts",
    )
    mock_cm = MagicMock()
    mock_cm.__enter__ = lambda s: s
    mock_cm.__exit__ = MagicMock(return_value=False)
    with (
        patch(
            "socket.getaddrinfo",
            return_value=[(2, 1, 6, "", ("93.184.216.34", 443))],
        ),
        patch(
            "keeper_manifest.core.boundaries.net.safe_urlopen", return_value=mock_cm
        ) as mock_open,
    ):
        _notify_slack(drift, cfg)
    mock_open.assert_called_once()
    messages = [r.getMessage() for r in caplog.records]
    assert any("Slack drift alert sent" in m for m in messages)


def test_notify_slack_urlopen_failure_is_swallowed() -> None:
    """Slack webhook errors must be caught and logged, not raised."""
    drift = DriftResult(
        manifest_path="x.yaml",
        has_drift=True,
        plan_summary={"create": 1},
    )
    cfg = WatchConfig(
        manifest_paths=["x.yaml"],
        slack_webhook_url="https://hooks.slack.com/fake",
    )
    with (
        patch(
            "socket.getaddrinfo",
            return_value=[(2, 1, 6, "", ("93.184.216.34", 443))],
        ),
        patch(
            "keeper_manifest.core.boundaries.net.safe_urlopen", side_effect=OSError("network down")
        ),
    ):
        _notify_slack(drift, cfg)


def test_notify_servicenow_skips_without_credentials() -> None:
    drift = DriftResult(manifest_path="m.yaml", has_drift=True, plan_summary={})
    cfg = WatchConfig(manifest_paths=["m.yaml"])  # no ServiceNow fields
    assert _notify_servicenow(drift, cfg) is None


def test_notify_servicenow_success_returns_ticket_number() -> None:
    """ServiceNow POST success must return incident number from JSON body."""
    drift = DriftResult(
        manifest_path="m.yaml",
        has_drift=True,
        plan_summary={"create": 1, "update": 0, "delete": 0, "conflict": 0},
    )
    cfg = WatchConfig(
        manifest_paths=["m.yaml"],
        servicenow_instance="dev.example.service-now.com",
        servicenow_api_key="user:pass",
        servicenow_table="incident",
    )
    body = json.dumps({"result": {"number": "INC10001"}}).encode()
    mock_resp = MagicMock()
    mock_resp.read.return_value = body
    mock_ctx = MagicMock()
    mock_ctx.__enter__.return_value = mock_resp
    mock_ctx.__exit__.return_value = False
    with patch("keeper_manifest.core.boundaries.net.safe_urlopen", return_value=mock_ctx):
        ticket = _notify_servicenow(drift, cfg)
    assert ticket == "INC10001"


def test_notify_servicenow_success_uses_unknown_when_number_missing() -> None:
    """Missing result.number still completes; code uses default 'unknown'."""
    drift = DriftResult(
        manifest_path="m.yaml",
        has_drift=True,
        plan_summary={},
    )
    cfg = WatchConfig(
        manifest_paths=["m.yaml"],
        servicenow_instance="dev.example.service-now.com",
        servicenow_api_key="k",
    )
    mock_resp = MagicMock()
    mock_resp.read.return_value = json.dumps({"result": {}}).encode()
    mock_ctx = MagicMock()
    mock_ctx.__enter__.return_value = mock_resp
    mock_ctx.__exit__.return_value = False
    with patch("keeper_manifest.core.boundaries.net.safe_urlopen", return_value=mock_ctx):
        ticket = _notify_servicenow(drift, cfg)
    assert ticket == "unknown"


def test_require_http_url_allows_localhost_http() -> None:
    assert (
        _require_http_url("http://localhost:8765/hook", label="hook")
        == "http://localhost:8765/hook"
    )


def test_require_http_url_allows_localhost_https() -> None:
    with patch(
        "socket.getaddrinfo",
        return_value=[(2, 1, 6, "", ("127.0.0.1", 8765))],
    ):
        assert (
            _require_http_url("https://localhost:8765/hook", label="hook")
            == "https://localhost:8765/hook"
        )
    # Transport in _notify_slack remains strict (http-only for loopback hosts).
    drift = DriftResult(manifest_path="m.yaml", has_drift=True, plan_summary={"create": 1})
    cfg = WatchConfig(manifest_paths=["m.yaml"], slack_webhook_url="https://localhost:8765/hook")
    with (
        patch(
            "socket.getaddrinfo",
            return_value=[(2, 1, 6, "", ("127.0.0.1", 8765))],
        ),
        patch("keeper_manifest.core.boundaries.net.safe_urlopen") as mock_open,
    ):
        _notify_slack(drift, cfg)
    mock_open.assert_called_once()
    assert mock_open.call_args.kwargs.get("allow_http") is False
    assert mock_open.call_args.kwargs.get("allow_localhost") is False


@pytest.mark.parametrize(
    ("family", "resolved_ip"),
    [
        (2, "127.0.0.1"),
        (10, "::1"),
        (10, "::ffff:127.0.0.1"),
    ],
)
def test_require_http_url_rejects_remote_host_resolving_to_loopback(
    family: int,
    resolved_ip: str,
) -> None:
    with (
        patch(
            "socket.getaddrinfo",
            return_value=[(family, 1, 6, "", (resolved_ip, 443))],
        ),
        pytest.raises(ValueError, match="DNS rebinding detected"),
    ):
        _require_http_url("https://attacker.example/hook", label="slack_webhook_url")


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.2:8765/hook",
        "http://localhost.localdomain:8765/hook",
        "http://sub.localhost:8765/hook",
        "http://localhost.:8765/hook",
    ],
)
def test_require_http_url_rejects_non_exact_loopback_hosts(url: str) -> None:
    with pytest.raises(ValueError):
        _require_http_url(url, label="slack_webhook_url")


def test_require_http_url_rejects_remote_http() -> None:
    with pytest.raises(ValueError, match="https://"):
        _require_http_url("http://example.com/hook", label="hook")


def test_require_http_url_rejects_imds_and_userinfo_without_dispatch() -> None:
    drift = DriftResult(manifest_path="m.yaml", has_drift=True, plan_summary={"create": 1})
    for bad_url in (
        "https://169.254.169.254/latest/meta-data/",
        "http://169.254.169.254/latest/meta-data/",
        "https://user:secret@hooks.slack.com/services/T1/B1/X1",  # pragma: allowlist secret
        "http://user:secret@localhost:8765/hook",  # pragma: allowlist secret
    ):
        with pytest.raises(ValueError):
            _require_http_url(bad_url, label="slack_webhook_url")
        with patch("keeper_manifest.core.boundaries.net.safe_urlopen") as mock_open:
            assert (
                _notify_slack(
                    drift,
                    WatchConfig(manifest_paths=["m.yaml"], slack_webhook_url=bad_url),
                )
                is False
            )
            mock_open.assert_not_called()


def test_c324_slack_path_credentials_scrubbed_on_validation_and_transport_errors(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """C324: raw Slack webhook URL never leaks in ValueError or Slack exception logs."""
    marker = "kmSlackPathSecret445566"
    invalid_url = f"http://remote.example.com/services/T1/{marker}"
    valid_url = f"https://hooks.slack.com/services/T1/{marker}"

    with pytest.raises(ValueError) as exc_info:
        _require_http_url(invalid_url, label="slack_webhook_url")
    assert marker not in str(exc_info.value)

    drift = DriftResult(manifest_path="m.yaml", has_drift=True, plan_summary={"create": 1})
    caplog.clear()
    with caplog.at_level("WARNING"):
        assert (
            _notify_slack(
                drift,
                WatchConfig(manifest_paths=["m.yaml"], slack_webhook_url=invalid_url),
            )
            is False
        )
    assert marker not in caplog.text
    assert "Slack notification skipped" in caplog.text

    caplog.clear()
    with (
        caplog.at_level("WARNING"),
        patch(
            "socket.getaddrinfo",
            return_value=[(2, 1, 6, "", ("93.184.216.34", 443))],
        ),
        patch(
            "keeper_manifest.core.boundaries.net.safe_urlopen",
            side_effect=RuntimeError(f"transport failed for {valid_url}"),
        ),
    ):
        assert (
            _notify_slack(
                drift,
                WatchConfig(manifest_paths=["m.yaml"], slack_webhook_url=valid_url),
            )
            is False
        )
    assert marker not in caplog.text
    assert "Slack notification failed" in caplog.text


def test_notify_servicenow_request_failure_returns_none() -> None:
    """HTTP or parse errors must return None and not raise."""
    drift = DriftResult(manifest_path="m.yaml", has_drift=True, plan_summary={})
    cfg = WatchConfig(
        manifest_paths=["m.yaml"],
        servicenow_instance="dev.example.service-now.com",
        servicenow_api_key="k",
    )
    with patch(
        "keeper_manifest.core.boundaries.net.safe_urlopen", side_effect=ValueError("bad response")
    ):
        assert _notify_servicenow(drift, cfg) is None


def test_create_and_push_branch_oserror_returns_false() -> None:
    """OSError from subprocess.run must short-circuit with False."""
    with patch("subprocess.run", side_effect=OSError("no git")):
        ok = _create_and_push_branch("b", "manifest.yaml", {}, "main")
    assert ok is False


def test_create_and_push_branch_nonzero_exit_returns_false() -> None:
    """Non-zero git step must return False (after try block, not OSError)."""
    fail = MagicMock(returncode=1, stderr="rejected", stdout="")
    with patch("subprocess.run", return_value=fail):
        ok = _create_and_push_branch("b", "manifest.yaml", {}, "main")
    assert ok is False


def test_create_and_push_branch_all_git_steps_succeed() -> None:
    """All git validation + staged check + branch/commit/push/restore commands succeeding must return True."""
    ok_result = MagicMock(returncode=0, stderr="", stdout="")
    with patch("subprocess.run", return_value=ok_result) as mock_run:
        ok = _create_and_push_branch("feature/x", "dir/manifest.yaml", {"GIT": "1"}, "main")
    assert ok is True
    assert mock_run.call_count == 7


def test_create_and_push_branch_refuses_staged_files() -> None:
    """Staged index entries must be refused before creating or pushing a branch."""
    calls: list[list[str]] = []

    def _fake_run(cmd: list[str], **_kwargs: object) -> MagicMock:
        calls.append(list(cmd))
        if "diff" in cmd and "--cached" in cmd:
            return MagicMock(returncode=0, stderr="", stdout="wip_secret.env\n")
        return MagicMock(returncode=0, stderr="", stdout="")

    with patch("subprocess.run", side_effect=_fake_run):
        ok = _create_and_push_branch("feature/x", "dir/manifest.yaml", {}, "main")
    assert ok is False
    assert all("commit" not in c and "push" not in c for c in calls)


def test_exec_and_capture_bounds_stdout_and_stderr_reads(monkeypatch: pytest.MonkeyPatch) -> None:
    """File-backed capture reads at most _MAX_PLAN_STDOUT_BYTES + 1 bytes per stream."""
    import os

    from keeper_manifest_drift_watch import drift_watch

    monkeypatch.setattr(drift_watch, "_MAX_PLAN_STDOUT_BYTES", 16)

    def _fake_run(resolved: object, **kwargs: object) -> MagicMock:
        del resolved
        os.write(int(kwargs["stdout"]), b"A" * 64)
        os.write(int(kwargs["stderr"]), b"B" * 64)
        return MagicMock(returncode=0, stdout=None, stderr=None)

    monkeypatch.setattr(
        drift_watch.km_exec.UserCommandExec, "resolve_and_audit", lambda cmd, cwd=None: cmd
    )
    monkeypatch.setattr(drift_watch.km_exec.UserCommandExec, "run", _fake_run)

    res = drift_watch._exec_and_capture(["echo", "ok"], cwd=None, env={}, timeout=5.0)
    assert len(res.stdout) == 17
    assert len(res.stderr) == 17


def test_open_github_pr_warns_and_skips_without_credentials() -> None:
    """Missing repo or token must log and return None without subprocess."""
    drift = DriftResult(
        manifest_path="m.yaml",
        has_drift=True,
        plan_summary={"create": 1},
    )
    cfg = WatchConfig(manifest_paths=["m.yaml"], dry_run=False)
    with patch("keeper_manifest_drift_watch.drift_watch.subprocess.run") as mock_run:
        url = _open_github_pr(drift, cfg, "branch")
    assert url is None
    mock_run.assert_not_called()


def test_open_github_pr_returns_none_when_branch_creation_fails() -> None:
    with patch(
        "keeper_manifest_drift_watch.drift_watch._create_and_push_branch",
        return_value=False,
    ):
        drift = DriftResult(
            manifest_path="m.yaml",
            has_drift=True,
            plan_summary={},
        )
        cfg = WatchConfig(
            manifest_paths=["m.yaml"],
            github_repo="o/r",
            github_token="tok",
            dry_run=False,
        )
        assert _open_github_pr(drift, cfg, "b") is None


def test_open_github_pr_returns_none_when_gh_fails(fake_gh_resolver: Path) -> None:
    del fake_gh_resolver
    git_ok = MagicMock(returncode=0, stderr="", stdout="")
    gh_fail = MagicMock(returncode=1, stderr="gh failed", stdout="")
    drift = DriftResult(
        manifest_path="m.yaml",
        has_drift=True,
        plan_summary={},
    )
    cfg = WatchConfig(
        manifest_paths=["m.yaml"],
        github_repo="o/r",
        github_token="tok",
        dry_run=False,
    )
    with patch(
        "keeper_manifest_drift_watch.drift_watch.subprocess.run",
        side_effect=[git_ok, git_ok, git_ok, git_ok, git_ok, git_ok, git_ok, gh_fail],
    ) as mock_run:
        assert _open_github_pr(drift, cfg, "br") is None
    assert mock_run.call_count == 8


def test_open_github_pr_returns_url_when_gh_succeeds(fake_gh_resolver: Path) -> None:
    del fake_gh_resolver
    git_ok = MagicMock(returncode=0, stderr="", stdout="")
    gh_ok = MagicMock(
        returncode=0,
        stderr="",
        stdout="https://github.com/o/r/pull/99\n",
    )
    drift = DriftResult(
        manifest_path="m.yaml",
        has_drift=True,
        plan_summary={},
    )
    cfg = WatchConfig(
        manifest_paths=["m.yaml"],
        github_repo="o/r",
        github_token="tok",
        dry_run=False,
    )
    with patch(
        "keeper_manifest_drift_watch.drift_watch.subprocess.run",
        side_effect=[git_ok, git_ok, git_ok, git_ok, git_ok, git_ok, git_ok, gh_ok],
    ):
        url = _open_github_pr(drift, cfg, "br")
    assert url == "https://github.com/o/r/pull/99"


def test_watch_loop_one_iteration_then_interrupt(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercise plan error, no drift, drift+PR paths; exit on sleep."""
    state_file = str(tmp_path / "daemon-one-iter.json")
    monkeypatch.setenv("KEEPER_MANIFEST_DRIFT_WATCH_STATE_FILE", state_file)
    cfg = WatchConfig(
        manifest_paths=["bad.yaml", "clean.yaml", "drift.yaml"],
        poll_interval_seconds=1,
        dry_run=False,
        github_repo="o/r",
        github_token="t",
        require_clean_git=False,
        state_file=state_file,
    )

    def plan_side_effect(path: str, *, repo_dir: str | None = None) -> DriftResult:
        if path == "bad.yaml":
            return DriftResult(manifest_path=path, has_drift=False, error="plan blew up")
        if path == "clean.yaml":
            return DriftResult(
                manifest_path=path,
                has_drift=False,
                plan_summary={"noop": 1},
            )
        return DriftResult(
            manifest_path=path,
            has_drift=True,
            plan_summary={"create": 1},
        )

    pr_mock = MagicMock(return_value="https://github.com/o/r/pull/1")
    with (
        patch(
            "keeper_manifest_drift_watch.drift_watch._run_keeper_manifest_plan",
            side_effect=plan_side_effect,
        ),
        patch("keeper_manifest_drift_watch.drift_watch._notify_slack"),
        patch("keeper_manifest_drift_watch.drift_watch._notify_servicenow"),
        patch("keeper_manifest_drift_watch.drift_watch._open_github_pr", pr_mock),
        patch(
            "keeper_manifest_drift_watch.drift_watch.time.sleep",
            side_effect=KeyboardInterrupt,
        ),
    ):
        with pytest.raises(KeyboardInterrupt):
            watch_loop(cfg)

    pr_mock.assert_called_once()


def test_watch_loop_dry_run_skips_open_github_pr(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state_file = str(tmp_path / "daemon-dry-run.json")
    monkeypatch.setenv("KEEPER_MANIFEST_DRIFT_WATCH_STATE_FILE", state_file)
    cfg = WatchConfig(
        manifest_paths=["only.yaml"],
        poll_interval_seconds=0,
        dry_run=True,
        github_repo="o/r",
        state_file=state_file,
    )
    drift = DriftResult(
        manifest_path="only.yaml",
        has_drift=True,
        plan_summary={"update": 1},
    )
    pr_mock = MagicMock()
    with (
        patch(
            "keeper_manifest_drift_watch.drift_watch._run_keeper_manifest_plan", return_value=drift
        ),
        patch("keeper_manifest_drift_watch.drift_watch._notify_slack"),
        patch("keeper_manifest_drift_watch.drift_watch._notify_servicenow"),
        patch("keeper_manifest_drift_watch.drift_watch._open_github_pr", pr_mock),
        patch(
            "keeper_manifest_drift_watch.drift_watch.time.sleep",
            side_effect=KeyboardInterrupt,
        ),
    ):
        with pytest.raises(KeyboardInterrupt):
            watch_loop(cfg)
    pr_mock.assert_not_called()


def test_watch_loop_inner_exception_is_logged_and_continues(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state_file = str(tmp_path / "daemon-inner-exc.json")
    monkeypatch.setenv("KEEPER_MANIFEST_DRIFT_WATCH_STATE_FILE", state_file)
    cfg = WatchConfig(
        manifest_paths=["a.yaml", "b.yaml"],
        poll_interval_seconds=0,
        state_file=state_file,
    )

    def plan_side_effect(path: str, *, repo_dir: str | None = None) -> DriftResult:
        if path == "a.yaml":
            raise RuntimeError("boom")
        return DriftResult(
            manifest_path=path,
            has_drift=False,
            plan_summary={},
        )

    with (
        patch(
            "keeper_manifest_drift_watch.drift_watch._run_keeper_manifest_plan",
            side_effect=plan_side_effect,
        ),
        patch(
            "keeper_manifest_drift_watch.drift_watch.time.sleep",
            side_effect=KeyboardInterrupt,
        ),
    ):
        with pytest.raises(KeyboardInterrupt):
            watch_loop(cfg)


def test_b2_10_drift_watch_redacts_secrets_allows_localhost_slack_and_sanitizes_branch_slug(
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
    fake_gh_resolver: Path,
) -> None:
    del fake_gh_resolver
    """B2-10: Redact subprocess stderr/log secrets, allow localhost HTTP Slack via safe_urlopen, sanitize branch slug."""
    import logging

    caplog.set_level(logging.INFO, logger="keeper_manifest_drift_watch.drift_watch")
    canary_pw = "DriftWatchSecretPass987654"  # pragma: allowlist secret
    canary_gh = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"  # pragma: allowlist secret
    monkeypatch.setenv("KEEPER_PASSWORD", canary_pw)
    b2_state_file = str(tmp_path / "daemon-b2-10.json")
    monkeypatch.setenv("KEEPER_MANIFEST_DRIFT_WATCH_STATE_FILE", b2_state_file)

    # 1. _run_keeper_manifest_plan scrubs secret assignments & env secrets from error string.
    with patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(
            returncode=1,
            stdout="",
            stderr=f"auth failed password={canary_pw} token={canary_gh}",
        )
        plan_res = _run_keeper_manifest_plan("m.yaml")
    assert plan_res.error is not None
    assert canary_pw not in plan_res.error
    assert canary_gh not in plan_res.error

    # 2. _create_and_push_branch and _open_github_pr scrub secrets from logged errors.
    caplog.clear()
    with patch("subprocess.run") as mock_git:
        mock_git.return_value = MagicMock(
            returncode=128,
            stdout="",
            stderr=f"fatal: https://x-access-token:{canary_gh}@github.com/o/r.git password={canary_pw}",
        )
        assert _create_and_push_branch("b", "m.yaml", {"GITHUB_TOKEN": canary_gh}, "main") is False
    assert canary_pw not in caplog.text
    assert canary_gh not in caplog.text

    caplog.clear()
    git_ok = MagicMock(returncode=0, stderr="", stdout="")
    gh_fail = MagicMock(returncode=1, stderr=f"HTTP 401 Bad credentials {canary_gh}", stdout="")
    cfg_pr = WatchConfig(
        manifest_paths=["m.yaml"],
        github_repo="o/r",
        github_token=canary_gh,
        dry_run=False,
    )
    with patch(
        "keeper_manifest_drift_watch.drift_watch.subprocess.run",
        side_effect=[git_ok, git_ok, git_ok, git_ok, git_ok, git_ok, git_ok, gh_fail],
    ) as mock_pr_run:
        assert _open_github_pr(DriftResult("m.yaml", True, {"create": 1}), cfg_pr, "br") is None
    assert mock_pr_run.call_count == 8
    assert canary_gh not in caplog.text

    # 3. _notify_slack forwards allow_localhost=True ONLY for localhost http://.
    mock_cm = MagicMock()
    mock_cm.__enter__ = lambda s: s
    mock_cm.__exit__ = MagicMock(return_value=False)
    cfg_local_slack = WatchConfig(
        manifest_paths=["m.yaml"],
        slack_webhook_url="http://localhost:8765/webhook",
    )
    with patch(
        "keeper_manifest.core.boundaries.net.safe_urlopen", return_value=mock_cm
    ) as mock_open:
        _notify_slack(DriftResult("m.yaml", True, {"create": 1}), cfg_local_slack)
    mock_open.assert_called_once()
    assert (
        mock_open.call_args.kwargs.get("allow_localhost") is True
        or mock_open.call_args.kwargs.get("allow_private_targets") is True
    )

    cfg_remote_http = WatchConfig(
        manifest_paths=["m.yaml"],
        slack_webhook_url="http://example.com/webhook",
    )
    with patch("keeper_manifest.core.boundaries.net.safe_urlopen") as mock_remote:
        _notify_slack(DriftResult("m.yaml", True, {"create": 1}), cfg_remote_http)
    mock_remote.assert_not_called()

    # 4. watch_loop sanitizes branch names derived from manifest filenames with spaces / git-ref chars.
    weird_manifest = "dir/prod..pam~gate way:01.yaml"
    cfg_loop = WatchConfig(
        manifest_paths=[weird_manifest],
        poll_interval_seconds=1,
        dry_run=False,
        github_repo="o/r",
        github_token="tok",
        require_clean_git=False,
        state_file=b2_state_file,
    )
    pr_spy = MagicMock(return_value="https://github.com/o/r/pull/2")
    with (
        patch(
            "keeper_manifest_drift_watch.drift_watch._run_keeper_manifest_plan",
            return_value=DriftResult(weird_manifest, True, {"create": 1}),
        ),
        patch("keeper_manifest_drift_watch.drift_watch._notify_slack"),
        patch("keeper_manifest_drift_watch.drift_watch._notify_servicenow"),
        patch("keeper_manifest_drift_watch.drift_watch._open_github_pr", pr_spy),
        patch(
            "keeper_manifest_drift_watch.drift_watch.time.sleep",
            side_effect=KeyboardInterrupt,
        ),
    ):
        with pytest.raises(KeyboardInterrupt):
            watch_loop(cfg_loop)
    branch_arg = pr_spy.call_args.args[2]
    assert " " not in branch_arg
    assert ".." not in branch_arg
    assert "~" not in branch_arg
    assert ":" not in branch_arg


def test_drift_watch_security_sweep_regressions(
    caplog: pytest.LogCaptureFixture,
    tmp_path: Path,
) -> None:
    """#3 High & #5 Medium: scrubbed exceptions, leading-dash guards, shlex PR body, ServiceNow host."""
    import logging

    from keeper_manifest_drift_watch.drift_watch import (
        _format_pr_body,
        _notify_servicenow,
        _run_keeper_manifest_plan,
        _validate_git_branch_name,
    )

    caplog.set_level(logging.ERROR, logger="keeper_manifest_drift_watch.drift_watch")

    # 1. #3 High: watch_loop logs scrubbed error, not raw exception traceback containing secrets.
    canary = "DriftLoopTracebackSecret999"  # pragma: allowlist secret
    cfg = WatchConfig(
        manifest_paths=["a.yaml"],
        poll_interval_seconds=1,
        github_token=canary,
        slack_webhook_url=f"https://hooks.slack.com/services/T0/B0/{canary}",
        require_clean_git=False,
        state_file=str(tmp_path / "loop-state.json"),
    )
    caplog.clear()
    with (
        patch(
            "keeper_manifest_drift_watch.drift_watch._run_keeper_manifest_plan",
            side_effect=RuntimeError(f"boom {canary}"),
        ),
        patch(
            "keeper_manifest_drift_watch.drift_watch.time.sleep",
            side_effect=KeyboardInterrupt,
        ),
    ):
        with pytest.raises(KeyboardInterrupt):
            watch_loop(cfg)
    assert canary not in caplog.text
    assert "Unexpected error watching a.yaml" in caplog.text
    assert "Traceback" not in caplog.text

    # 2. #5 Medium: leading '-' manifest_path rejected before subprocess.
    with patch("subprocess.run") as mock_plan_run:
        res = _run_keeper_manifest_plan("--evil.yaml")
    mock_plan_run.assert_not_called()
    assert res.error is not None and "must not start with '-'" in res.error

    # 3. #5 Medium: invalid/flag-like git branch names rejected before checkout.
    with patch("subprocess.run") as mock_git_run:
        assert _validate_git_branch_name("-b") is False
        assert _validate_git_branch_name("--orphan") is False
    mock_git_run.assert_not_called()
    with patch("subprocess.run", return_value=MagicMock(returncode=0)) as mock_git_run:
        assert _create_and_push_branch("valid-branch", "m.yaml", {}, "--orphan") is False
    assert all("checkout" not in c.args[0] for c in mock_git_run.call_args_list)

    # 4. #5 Medium: _format_pr_body quotes manifest_path for shell safety.
    body = _format_pr_body(
        DriftResult(manifest_path="dir/foo$(id).yaml", has_drift=True, plan_summary={"create": 1})
    )
    assert "keeper-manifest plan 'dir/foo$(id).yaml' --out plan.json --json" in body
    assert (
        "keeper-manifest apply 'dir/foo$(id).yaml' --plan plan.json "
        "--expected-plan-sha256 '<plan_sha256>' --auto-approve"
    ) in body

    # 5. #5 Medium: _notify_servicenow rejects userinfo URLs and scrubs warning log.
    sn_secret = "SnowPassLeak123"  # pragma: allowlist secret
    sn_cfg = WatchConfig(
        manifest_paths=["m.yaml"],
        servicenow_instance=f"https://admin:{sn_secret}@dev.service-now.com",
        servicenow_api_key="k",
    )
    caplog.clear()
    with patch("keeper_manifest.core.boundaries.net.safe_urlopen") as mock_sn:
        assert _notify_servicenow(DriftResult("m.yaml", True, {"create": 1}), sn_cfg) is None
    mock_sn.assert_not_called()
    assert sn_secret not in caplog.text


def test_drift_watch_cli_invalid_dedup_ttl_env_uses_parser_error(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from keeper_manifest_drift_watch import cli

    monkeypatch.setenv("KEEPER_MANIFEST_DRIFT_WATCH_DEDUP_TTL_SECONDS", "not-an-int")
    with pytest.raises(SystemExit) as exc:
        cli.main(["m.yaml"])
    assert exc.value.code == 2
    assert "KEEPER_MANIFEST_DRIFT_WATCH_DEDUP_TTL_SECONDS" in capsys.readouterr().err


def test_drift_watch_cli_disables_abbrev_and_uses_exact_preview_token(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from keeper_manifest_drift_watch import cli

    # Prefix abbreviation '--inter' must be rejected (allow_abbrev=False).
    with pytest.raises(SystemExit) as exc_abbrev:
        cli.build_parser().parse_args(["--inter", "60", "m.yaml"])
    assert exc_abbrev.value.code == 2
    assert "unrecognized arguments: --inter" in capsys.readouterr().err

    # Substring match like 'not-drift-watch-really' must NOT unlock preview gate.
    monkeypatch.setenv("KEEPER_MANIFEST_PREVIEW", "other,not-drift-watch-really")
    with pytest.raises(SystemExit) as exc_preview:
        cli.main(["m.yaml"])
    assert exc_preview.value.code == 2
    assert "preview-gated" in capsys.readouterr().err

    # Exact comma-separated token must pass preview gate.
    monkeypatch.setenv("KEEPER_MANIFEST_PREVIEW", "foo, drift-watch , bar")
    with patch("keeper_manifest_drift_watch.cli.watch_loop") as mock_loop:
        assert cli.main(["--once", "m.yaml"]) == 0
    mock_loop.assert_called_once()
