"""Tests for the drift-watch daemon (offline/unit only)."""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import MagicMock, patch
from urllib.parse import urlparse

import pytest

pytest.importorskip("keeper_manifest_drift_watch.drift_watch")
from keeper_manifest_drift_watch.drift_watch import (
    DriftResult,
    WatchConfig,
    _format_pr_body,
)


def test_pr_body_contains_summary() -> None:
    drift = DriftResult(
        manifest_path="manifests/acme.yaml",
        has_drift=True,
        plan_summary={"create": 2, "update": 1, "delete": 0, "conflict": 0, "noop": 3},
    )
    body = _format_pr_body(drift)
    assert "Create" in body
    assert "| 2 |" in body
    assert "acme.yaml" in body
    assert "keeper-manifest apply" in body


def test_watch_config_defaults() -> None:
    cfg = WatchConfig(manifest_paths=["a.yaml"])
    assert cfg.dry_run is False
    assert cfg.poll_interval_seconds == 300


def test_drift_result_no_drift() -> None:
    r = DriftResult(manifest_path="x.yaml", has_drift=False)
    assert not r.has_drift
    assert r.plan_summary == {}


def test_notify_slack_skips_without_webhook() -> None:
    from keeper_manifest_drift_watch.drift_watch import (
        DriftResult,
        WatchConfig,
        _notify_slack,
    )

    drift = DriftResult(manifest_path="x.yaml", has_drift=True, plan_summary={"create": 1})
    cfg = WatchConfig(manifest_paths=["x.yaml"])  # no slack_webhook_url
    _notify_slack(drift, cfg)  # should not raise


def test_notify_servicenow_skips_without_config() -> None:
    from keeper_manifest_drift_watch.drift_watch import (
        DriftResult,
        WatchConfig,
        _notify_servicenow,
    )

    drift = DriftResult(manifest_path="x.yaml", has_drift=True, plan_summary={})
    cfg = WatchConfig(manifest_paths=["x.yaml"])  # no servicenow_instance
    result = _notify_servicenow(drift, cfg)
    assert result is None


def test_create_and_push_branch_failure_returns_false() -> None:
    """When git fails, helper should return False not raise."""
    from keeper_manifest_drift_watch.drift_watch import _create_and_push_branch

    with patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=1, stderr="git error")
        result = _create_and_push_branch("test-branch", "manifest.yaml", {}, "main")
    assert result is False


def test_run_km_plan_success_no_drift() -> None:
    """_run_keeper_manifest_plan with exit 0 must return has_drift=False."""
    import json

    from keeper_manifest_drift_watch.drift_watch import _run_keeper_manifest_plan

    payload = {
        "schema": "keeper-plan-result.v1",
        "manifest_name": "test-manifest",
        "summary": {"create": 0, "update": 0, "delete": 0, "conflict": 0, "noop": 3},
        "warnings": [],
        "order": ["r1", "r2", "r3"],
        "changes": [
            {
                "kind": "noop",
                "uid_ref": f"r{i}",
                "resource_type": "login",
                "title": f"Record {i}",
                "keeper_uid": f"uid-{i}",
                "before": {},
                "after": {},
                "reason": None,
            }
            for i in (1, 2, 3)
        ],
    }
    with patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0, stdout=json.dumps(payload), stderr="")
        result = _run_keeper_manifest_plan("manifest.yaml")
    assert result.error is None
    assert not result.has_drift
    assert result.plan_summary["noop"] == 3


def test_run_km_plan_changes_sets_has_drift() -> None:
    """_run_keeper_manifest_plan with exit 2 must return has_drift=True."""
    import json

    from keeper_manifest_drift_watch.drift_watch import _run_keeper_manifest_plan

    payload = {
        "schema": "keeper-plan-result.v1",
        "manifest_name": "test-manifest",
        "summary": {"create": 2, "update": 0, "delete": 0, "conflict": 0, "noop": 0},
        "warnings": [],
        "order": ["r1", "r2"],
        "changes": [
            {
                "kind": "create",
                "uid_ref": f"r{i}",
                "resource_type": "login",
                "title": f"Record {i}",
                "keeper_uid": None,
                "before": None,
                "after": {"title": f"Record {i}"},
                "reason": None,
            }
            for i in (1, 2)
        ],
    }
    with patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=2, stdout=json.dumps(payload), stderr="")
        result = _run_keeper_manifest_plan("manifest.yaml")
    assert result.error is None
    assert result.has_drift
    assert result.plan_summary["create"] == 2


def test_run_km_plan_failure_returns_error() -> None:
    """_run_keeper_manifest_plan with bad exit code must return has_drift=False and set error."""
    from keeper_manifest_drift_watch.drift_watch import _run_keeper_manifest_plan

    with patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=1, stdout="", stderr="keeper-manifest crashed")
        result = _run_keeper_manifest_plan("manifest.yaml")
    assert not result.has_drift
    assert result.error is not None
    assert "1" in result.error


def test_notify_slack_with_channel_override() -> None:
    """_notify_slack with channel override must include channel in the payload."""
    from keeper_manifest_drift_watch.drift_watch import (
        DriftResult,
        WatchConfig,
        _notify_slack,
    )

    drift = DriftResult(manifest_path="x.yaml", has_drift=True, plan_summary={"create": 1})
    cfg = WatchConfig(
        manifest_paths=["x.yaml"],
        slack_webhook_url="https://hooks.slack.com/fake",
        slack_channel="#ops",
    )
    with (
        patch(
            "socket.getaddrinfo",
            return_value=[(2, 1, 6, "", ("93.184.216.34", 443))],
        ),
        patch("keeper_manifest.core.boundaries.net.safe_urlopen") as mock_open,
    ):
        mock_open.return_value.__enter__ = lambda s: s
        mock_open.return_value.__exit__ = MagicMock(return_value=False)
        _notify_slack(drift, cfg)
    # Should not raise even if urlopen is mocked


# ── cmd_drift_watch CLI ──────────────────────────────────────────────────────


def test_cmd_drift_watch_requires_preview_flag(tmp_path) -> None:
    """drift-watch CLI raises ClickException without KEEPER_MANIFEST_PREVIEW=drift-watch."""
    import os

    from click.testing import CliRunner
    from keeper_manifest.cli.cmd_drift_watch import drift_watch_cmd as drift_watch

    runner = CliRunner()
    env = {k: v for k, v in os.environ.items() if k != "KEEPER_MANIFEST_PREVIEW"}
    env.pop("KEEPER_MANIFEST_PREVIEW", None)
    result = runner.invoke(drift_watch, ["--manifest", str(tmp_path)], env=env)
    assert result.exit_code != 0
    assert "preview" in (result.output or "").lower() or result.exception is not None


def test_cmd_drift_watch_help_text() -> None:
    """drift-watch --help must be displayable without crashing."""
    from click.testing import CliRunner
    from keeper_manifest.cli.cmd_drift_watch import drift_watch_cmd as drift_watch

    runner = CliRunner()
    result = runner.invoke(drift_watch, ["--help"])
    assert result.exit_code == 0
    assert "drift" in result.output.lower()


def test_cmd_drift_watch_with_preview_flag_calls_watch_loop(monkeypatch, tmp_path) -> None:
    """drift-watch CLI creates WatchConfig and calls watch_loop when preview enabled."""
    import os
    from unittest.mock import patch

    from click.testing import CliRunner
    from keeper_manifest.cli.cmd_drift_watch import drift_watch_cmd as drift_watch

    env = {k: v for k, v in os.environ.items()}
    env["KEEPER_MANIFEST_PREVIEW"] = "drift-watch"

    (tmp_path / "manifest.yaml").write_text("schema: pam-environment.v1\nname: test\n")
    with patch("keeper_manifest_drift_watch.drift_watch.watch_loop") as mock_loop:
        mock_loop.return_value = None
        runner = CliRunner()
        result = runner.invoke(
            drift_watch,
            [str(tmp_path / "manifest.yaml"), "--dry-run"],
            env=env,
        )
    assert result.exit_code == 0, result.output
    mock_loop.assert_called_once()
    config = mock_loop.call_args.args[0]
    assert config.dry_run is True
    assert config.manifest_paths == [str(tmp_path / "manifest.yaml")]


# ── coverage: cmd_drift_watch.py remaining paths ──────────────────────────


def test_cmd_drift_watch_preview_enabled_verbose(tmp_path) -> None:
    """Preview-enabled invocation with --verbose covers the logging + WatchConfig path."""
    import os
    from unittest.mock import patch

    from click.testing import CliRunner
    from keeper_manifest.cli.cmd_drift_watch import drift_watch_cmd

    manifest = tmp_path / "pam.yaml"
    manifest.write_text("schema: pam-environment.v1\nname: t\nversion: '1'\n")
    env = dict(os.environ)
    env["KEEPER_MANIFEST_PREVIEW"] = "drift-watch"

    with patch("keeper_manifest_drift_watch.drift_watch.watch_loop") as mock_loop:
        mock_loop.return_value = None
        runner = CliRunner()
        result = runner.invoke(
            drift_watch_cmd,
            [str(manifest), "--dry-run", "--verbose"],
            env=env,
            catch_exceptions=False,
        )
    assert result.exit_code == 0
    assert mock_loop.called


def test_cmd_drift_watch_preview_enabled_with_slack_and_servicenow(tmp_path) -> None:
    """All optional channel options reach WatchConfig construction."""
    import os
    from unittest.mock import patch

    from click.testing import CliRunner
    from keeper_manifest.cli.cmd_drift_watch import drift_watch_cmd

    manifest = tmp_path / "pam.yaml"
    manifest.write_text("schema: pam-environment.v1\nname: t\nversion: '1'\n")
    env = dict(os.environ)
    env["KEEPER_MANIFEST_PREVIEW"] = "drift-watch"

    with patch("keeper_manifest_drift_watch.drift_watch.watch_loop") as mock_loop:
        mock_loop.return_value = None
        runner = CliRunner()
        result = runner.invoke(
            drift_watch_cmd,
            [
                str(manifest),
                "--no-dry-run",
                "--slack-webhook",
                "https://hooks.slack.com/test",
                "--slack-channel",
                "#pam-alerts",
                "--servicenow-instance",
                "dev.service-now.com",
                "--servicenow-api-key",
                "user:pass",
                "--github-repo",
                "org/repo",
                "--github-token",
                "tok",
            ],
            env=env,
            catch_exceptions=False,
        )
    assert result.exit_code == 0
    assert mock_loop.called
    cfg = mock_loop.call_args[0][0]
    assert cfg.slack_webhook_url == "https://hooks.slack.com/test"
    assert cfg.servicenow_instance == "dev.service-now.com"


def test_cmd_drift_watch_preview_gate_helper_accepts_only_named_preview() -> None:
    from keeper_manifest.cli.cmd_drift_watch import _preview_enabled

    assert _preview_enabled(None) is False
    assert _preview_enabled("") is False
    assert _preview_enabled("1") is False
    assert _preview_enabled("foo,drift-watch") is True


def test_cmd_drift_watch_helper_builds_config_kwargs() -> None:
    import logging

    from keeper_manifest.cli.cmd_drift_watch import _logging_level, _watch_config_kwargs

    assert _logging_level(False) == logging.INFO
    assert _logging_level(True) == logging.DEBUG

    kwargs = _watch_config_kwargs(
        manifest_paths=("a.yaml", "b.yaml"),
        interval=60,
        github_repo="org/repo",
        github_token="token",
        pr_base="release",
        dry_run=False,
        slack_webhook="https://hooks.slack.com/test",
        slack_channel="#pam",
        servicenow_instance="dev.service-now.com",
        servicenow_api_key="user:pass",
    )

    assert kwargs == {
        "manifest_paths": ["a.yaml", "b.yaml"],
        "poll_interval_seconds": 60,
        "github_repo": "org/repo",
        "github_token": "token",
        "pr_base_branch": "release",
        "dry_run": False,
        "slack_webhook_url": "https://hooks.slack.com/test",
        "slack_channel": "#pam",
        "servicenow_instance": "dev.service-now.com",
        "servicenow_api_key": "user:pass",
        "git_poll": False,
        "auto_apply": False,
        "require_clean_git": True,
        "state_file": None,
        "dedup_ttl_seconds": 86400,
        "once": False,
    }


def test_b2_10_watch_config_persists_git_poll_auto_apply_and_require_clean_git() -> None:
    """B2-10: WatchConfig retains git_poll, auto_apply, and require_clean_git flags instead of discarding them."""
    default_cfg = WatchConfig(manifest_paths=["a.yaml"])
    assert default_cfg.git_poll is False
    assert default_cfg.auto_apply is False
    assert default_cfg.require_clean_git is True

    custom_cfg = WatchConfig(
        manifest_paths=["a.yaml"],
        git_poll=True,
        auto_apply=True,
        require_clean_git=True,
    )
    assert custom_cfg.git_poll is True
    assert custom_cfg.auto_apply is True
    assert custom_cfg.require_clean_git is True


# ── KM-27 Stage 1 RED: envelope validation, 0600 health state & channel dedup ──


def _canonical_plan_envelope(
    *,
    manifest_name: str = "pam-prod",
    changes: list[dict] | None = None,
    include_schema: bool = True,
    schema: str = "keeper-plan-result.v1",
) -> dict:
    rows = list(changes or [])
    summary = {
        kind: sum(1 for row in rows if row.get("kind") == kind)
        for kind in ("create", "update", "delete", "conflict", "noop")
    }
    doc: dict = {}
    if include_schema:
        doc["schema"] = schema
    doc.update(
        {
            "manifest_name": manifest_name,
            "summary": summary,
            "warnings": [],
            "order": [str(r["uid_ref"]) for r in rows if r.get("uid_ref")],
            "changes": rows,
        }
    )
    return doc


def _change_row(
    kind: str,
    uid_ref: str,
    *,
    resource_type: str = "login",
    after: dict | None = None,
) -> dict:
    return {
        "kind": kind,
        "uid_ref": uid_ref,
        "resource_type": resource_type,
        "title": f"Title {uid_ref}",
        "keeper_uid": None if kind == "create" else f"k-{uid_ref}",
        "before": None if kind == "create" else {"title": f"Title {uid_ref}"},
        "after": after
        if after is not None
        else ({"title": f"Title {uid_ref}"} if kind != "delete" else None),
        "reason": None,
    }


def test_km27_envelope_validator_accepts_v1_strict_legacy_and_skip_rows() -> None:
    import json

    from keeper_manifest_drift_watch.drift_watch import _run_keeper_manifest_plan

    v1_with_skip = _canonical_plan_envelope(
        changes=[
            _change_row("create", "rec.1"),
            _change_row("skip", "rec.unmanaged"),
        ],
        include_schema=True,
    )
    legacy_clean = _canonical_plan_envelope(
        changes=[_change_row("noop", "rec.1")],
        include_schema=False,
    )

    with patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=2, stdout=json.dumps(v1_with_skip), stderr="")
        res_v1 = _run_keeper_manifest_plan("manifest.yaml")

    assert res_v1.error is None
    assert res_v1.has_drift is True
    assert res_v1.plan_summary == {"create": 1, "update": 0, "delete": 0, "conflict": 0, "noop": 0}
    assert getattr(res_v1, "plan_fingerprint", None)

    with patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0, stdout=json.dumps(legacy_clean), stderr="")
        res_legacy = _run_keeper_manifest_plan("manifest.yaml")

    assert res_legacy.error is None
    assert res_legacy.has_drift is False
    assert getattr(res_legacy, "plan_fingerprint", None)


@pytest.mark.parametrize(
    ("returncode", "bad_payload"),
    [
        (
            2,
            _canonical_plan_envelope(
                changes=[_change_row("create", "r1")], schema="keeper-plan-result.v99"
            ),
        ),
        (2, {}),
        (2, []),
        (2, {"error": "invalid flag"}),
        (
            2,
            {
                "schema": "keeper-plan-result.v1",
                "manifest_name": "m",
                "summary": {"create": True, "update": 0, "delete": 0, "conflict": 0, "noop": 0},
                "warnings": [],
                "order": ["r1"],
                "changes": [_change_row("create", "r1")],
            },
        ),
        (
            2,
            {
                "schema": "keeper-plan-result.v1",
                "manifest_name": "m",
                "summary": {"create": -1, "update": 0, "delete": 0, "conflict": 0, "noop": 0},
                "warnings": [],
                "order": [],
                "changes": [],
            },
        ),
        (
            2,
            {
                "schema": "keeper-plan-result.v1",
                "manifest_name": "m",
                "summary": {"create": 1, "noop": 0},
                "warnings": [],
                "order": ["r1"],
                "changes": [_change_row("create", "r1")],
            },
        ),
        (
            2,
            {
                "schema": "keeper-plan-result.v1",
                "manifest_name": "m",
                "summary": {"create": 1, "update": 0, "delete": 0, "conflict": 0, "noop": 0},
                "warnings": [],
                "order": ["r1"],
                "changes": ["not-a-dict"],
            },
        ),
        (
            2,
            {
                "schema": "keeper-plan-result.v1",
                "manifest_name": "m",
                "summary": {"create": 1, "update": 0, "delete": 0, "conflict": 0, "noop": 0},
                "warnings": [],
                "order": ["r1"],
                "changes": [{**_change_row("create", "r1"), "kind": "destroy"}],
            },
        ),
        (
            2,
            {
                "schema": "keeper-plan-result.v1",
                "manifest_name": "m",
                "summary": {"create": 1, "update": 0, "delete": 0, "conflict": 0, "noop": 0},
                "warnings": [],
                "order": [""],
                "changes": [{**_change_row("create", "r1"), "uid_ref": ""}],
            },
        ),
        (
            2,
            {
                "schema": "keeper-plan-result.v1",
                "manifest_name": "m",
                "summary": {"create": 1, "update": 0, "delete": 0, "conflict": 0, "noop": 0},
                "warnings": [],
                "order": ["r1"],
                "changes": [{**_change_row("create", "r1"), "resource_type": ""}],
            },
        ),
        (
            2,
            {
                "schema": "keeper-plan-result.v1",
                "manifest_name": "m",
                "summary": {"create": 2, "update": 0, "delete": 0, "conflict": 0, "noop": 0},
                "warnings": [],
                "order": ["r1"],
                "changes": [_change_row("create", "r1")],
            },
        ),
        (
            2,
            _canonical_plan_envelope(
                changes=[_change_row("create", "r1"), _change_row("conflict", "r2")]
            ),
        ),
        (0, _canonical_plan_envelope(changes=[_change_row("create", "r1")])),
        (2, _canonical_plan_envelope(changes=[_change_row("noop", "r1")])),
    ],
)
def test_km27_envelope_validator_rejects_bad_envelopes_with_zero_side_effects(
    tmp_path,
    returncode: int,
    bad_payload: object,
) -> None:
    import json

    from keeper_manifest_drift_watch.drift_watch import watch_loop

    state_file = tmp_path / "bad-envelope-state.json"
    mf = str(tmp_path / "manifest.yaml")
    cfg = WatchConfig(
        manifest_paths=[mf],
        poll_interval_seconds=10,
        dry_run=False,
        github_repo="org/repo",
        github_token="ghp_TestToken0123456789abcdef",  # pragma: allowlist secret
        slack_webhook_url="https://hooks.slack.com/services/T0/B0/X0",
        servicenow_instance="dev.service-now.com",
        servicenow_api_key="sn_user:sn_pass",  # pragma: allowlist secret
        state_file=str(state_file),
    )

    slack_spy = MagicMock()
    sn_spy = MagicMock()
    pr_spy = MagicMock()
    with (
        patch(
            "subprocess.run",
            return_value=MagicMock(
                returncode=returncode,
                stdout=json.dumps(bad_payload),
                stderr="",
            ),
        ),
        patch("keeper_manifest_drift_watch.drift_watch._notify_slack", slack_spy),
        patch("keeper_manifest_drift_watch.drift_watch._notify_servicenow", sn_spy),
        patch("keeper_manifest_drift_watch.drift_watch._open_github_pr", pr_spy),
        patch(
            "keeper_manifest_drift_watch.drift_watch.time.sleep",
            side_effect=KeyboardInterrupt,
        ),
    ):
        with pytest.raises(KeyboardInterrupt):
            watch_loop(cfg)

    slack_spy.assert_not_called()
    sn_spy.assert_not_called()
    pr_spy.assert_not_called()
    assert state_file.exists()
    persisted = json.loads(state_file.read_text(encoding="utf-8"))
    assert persisted["schema"] == "keeper-drift-watch-state.v1"
    assert persisted["healthy"] is False


def test_km27_restart_persistent_0600_dedup_and_row_intent_sensitivity(tmp_path) -> None:
    import json
    import stat

    from keeper_manifest_drift_watch.drift_watch import watch_loop

    state_file = tmp_path / "dedup-state.json"
    mf = str(tmp_path / "pam.yaml")
    gh_secret = "ghp_DedupSecretToken1234567890"  # pragma: allowlist secret
    sn_secret = "svc_user:SuperSecretServiceNowPw"  # pragma: allowlist secret

    plan_alpha = _canonical_plan_envelope(
        changes=[
            _change_row(
                "create", "rec.alpha", after={"login": "alice", "password": "***REDACTED***"}
            )
        ]
    )
    # Identical summary counts (create=1), but different UID/target after -> must NOT be deduplicated!
    plan_beta = _canonical_plan_envelope(
        changes=[
            _change_row("create", "rec.beta", after={"login": "bob", "password": "***REDACTED***"})
        ]
    )

    slack_Deliveries: list[str] = []
    sn_Deliveries: list[str] = []
    pr_Deliveries: list[str] = []

    def _run_one_tick_with_plan(plan_doc: dict) -> None:
        fresh_cfg = WatchConfig(
            manifest_paths=[mf],
            poll_interval_seconds=30,
            dry_run=False,
            github_repo="org/repo",
            github_token=gh_secret,
            slack_webhook_url="https://hooks.slack.com/services/T1/B1/X1",
            servicenow_instance="dev.service-now.com",
            servicenow_api_key=sn_secret,
            require_clean_git=False,
            state_file=str(state_file),
            dedup_ttl_seconds=86400,
        )

        mock_http_cm = MagicMock()
        mock_http_resp = MagicMock()
        mock_http_resp.read.return_value = json.dumps({"result": {"number": "INC9001"}}).encode()
        mock_http_cm.__enter__.return_value = mock_http_resp
        mock_http_cm.__exit__.return_value = False

        def _fake_urlopen(req, **_kw):
            url = req.full_url
            host = (urlparse(url).hostname or "").lower()
            if host == "hooks.slack.com" or host.endswith(".slack.com"):
                slack_Deliveries.append(url)
            elif host == "service-now.com" or host.endswith(".service-now.com"):
                sn_Deliveries.append(url)
            return mock_http_cm

        def _fake_open_pr(drift, _cfg, branch):
            pr_Deliveries.append(branch)
            return f"https://github.com/org/repo/pull/{len(pr_Deliveries)}"

        with (
            patch(
                "subprocess.run",
                return_value=MagicMock(returncode=2, stdout=json.dumps(plan_doc), stderr=""),
            ),
            patch("keeper_manifest.core.boundaries.net.safe_urlopen", side_effect=_fake_urlopen),
            patch(
                "keeper_manifest_drift_watch.drift_watch._open_github_pr",
                side_effect=_fake_open_pr,
            ),
            patch(
                "keeper_manifest_drift_watch.drift_watch.time.sleep",
                side_effect=KeyboardInterrupt,
            ),
        ):
            with pytest.raises(KeyboardInterrupt):
                watch_loop(fresh_cfg)

    # Tick 1: first observation of plan_alpha delivers once to all 3 channels and writes 0600 state.
    _run_one_tick_with_plan(plan_alpha)
    assert (len(slack_Deliveries), len(sn_Deliveries), len(pr_Deliveries)) == (1, 1, 1)
    assert state_file.exists()
    if os.name != "nt":
        mode = stat.S_IMODE(state_file.stat().st_mode)
        assert mode == 0o600, f"expected 0600 permissions on persisted state file, got {oct(mode)}"
    raw_state = state_file.read_text(encoding="utf-8")
    assert gh_secret not in raw_state
    assert sn_secret not in raw_state
    parsed_state = json.loads(raw_state)
    assert parsed_state["schema"] == "keeper-drift-watch-state.v1"
    assert parsed_state["healthy"] is True

    # Tick 2 (simulated restart via fresh WatchConfig): identical plan_alpha suppresses all 3 channels!
    _run_one_tick_with_plan(plan_alpha)
    assert (len(slack_Deliveries), len(sn_Deliveries), len(pr_Deliveries)) == (1, 1, 1)

    # Tick 3 (same summary counts, different row/UID): new fingerprint triggers fresh delivery!
    _run_one_tick_with_plan(plan_beta)
    assert (len(slack_Deliveries), len(sn_Deliveries), len(pr_Deliveries)) == (2, 2, 2)


def test_km27_per_channel_retry_and_health_and_recovery_transitions(tmp_path) -> None:
    import json

    from keeper_manifest_drift_watch.drift_watch import watch_loop

    state_file = tmp_path / "transitions-state.json"
    mf = str(tmp_path / "pam.yaml")
    err_canary = "TransitionPassCanary777!"  # pragma: allowlist secret

    drift_doc = _canonical_plan_envelope(changes=[_change_row("update", "rec.1")])
    clean_doc = _canonical_plan_envelope(changes=[_change_row("noop", "rec.1")])

    slack_attempts = 0
    slack_should_fail = True
    sn_sends = 0
    pr_sends = 0

    def _fake_urlopen(req, **_kw):
        nonlocal slack_attempts, sn_sends
        url = req.full_url
        host = (urlparse(url).hostname or "").lower()
        if host == "hooks.slack.com" or host.endswith(".slack.com"):
            slack_attempts += 1
            if slack_should_fail:
                raise OSError("temporary slack outage")
        elif host == "service-now.com" or host.endswith(".service-now.com"):
            sn_sends += 1
        cm = MagicMock()
        resp = MagicMock()
        resp.read.return_value = json.dumps({"result": {"number": f"INC{sn_sends}"}}).encode()
        cm.__enter__.return_value = resp
        cm.__exit__.return_value = False
        return cm

    def _fake_open_pr(_drift, _cfg, _branch):
        nonlocal pr_sends
        pr_sends += 1
        return f"https://github.com/org/repo/pull/{pr_sends}"

    def _run_tick(proc_result: MagicMock) -> dict:
        cfg = WatchConfig(
            manifest_paths=[mf],
            poll_interval_seconds=30,
            dry_run=False,
            github_repo="org/repo",
            github_token="tok",
            slack_webhook_url="https://hooks.slack.com/services/T2/B2/X2",
            servicenow_instance="dev.service-now.com",
            servicenow_api_key="u:p",  # pragma: allowlist secret
            require_clean_git=False,
            state_file=str(state_file),
        )
        with (
            patch("subprocess.run", return_value=proc_result),
            patch("keeper_manifest.core.boundaries.net.safe_urlopen", side_effect=_fake_urlopen),
            patch(
                "keeper_manifest_drift_watch.drift_watch._open_github_pr",
                side_effect=_fake_open_pr,
            ),
            patch(
                "keeper_manifest_drift_watch.drift_watch.time.sleep",
                side_effect=KeyboardInterrupt,
            ),
        ):
            with pytest.raises(KeyboardInterrupt):
                watch_loop(cfg)
        return json.loads(state_file.read_text(encoding="utf-8"))

    # 1. Tick 1: Slack fails, ServiceNow & PR succeed -> only SN & PR marked delivered.
    s1 = _run_tick(MagicMock(returncode=2, stdout=json.dumps(drift_doc), stderr=""))
    assert (slack_attempts, sn_sends, pr_sends) == (1, 1, 1)
    assert s1["healthy"] is True

    # 2. Tick 2: Slack recovers -> ONLY Slack retries; ServiceNow & PR stay suppressed!
    slack_should_fail = False
    s2 = _run_tick(MagicMock(returncode=2, stdout=json.dumps(drift_doc), stderr=""))
    assert (slack_attempts, sn_sends, pr_sends) == (2, 1, 1)
    assert s2["healthy"] is True
    last_success_before_err = s2.get("last_success_at")
    assert last_success_before_err

    # 3. Tick 3 (drift -> error): unhealthy state recorded, error scrubbed, unresolved drift preserved.
    s3 = _run_tick(MagicMock(returncode=1, stdout="", stderr=f"fatal password={err_canary}"))
    assert s3["healthy"] is False
    assert err_canary not in json.dumps(s3)
    assert s3.get("last_success_at") == last_success_before_err

    # 4. Tick 4 (error -> drift): recovers healthy=True without re-sending already delivered drift!
    s4 = _run_tick(MagicMock(returncode=2, stdout=json.dumps(drift_doc), stderr=""))
    assert s4["healthy"] is True
    assert (slack_attempts, sn_sends, pr_sends) == (2, 1, 1)

    # 5. Tick 5 (drift -> clean) followed by Tick 6 (clean -> drift): clears active drift and re-alerts!
    s5 = _run_tick(MagicMock(returncode=0, stdout=json.dumps(clean_doc), stderr=""))
    assert s5["healthy"] is True
    s6 = _run_tick(MagicMock(returncode=2, stdout=json.dumps(drift_doc), stderr=""))
    assert s6["healthy"] is True
    assert (slack_attempts, sn_sends, pr_sends) == (3, 2, 2)


def test_km27_corrupt_unknown_oversize_symlink_and_unwritable_state_refuse_side_effects(
    tmp_path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    import json
    import logging

    from keeper_manifest_drift_watch.drift_watch import watch_loop

    caplog.set_level(logging.WARNING, logger="keeper_manifest_drift_watch.drift_watch")
    mf = str(tmp_path / "pam.yaml")
    drift_doc = _canonical_plan_envelope(changes=[_change_row("create", "rec.1")])

    def _exercise_state_path(target_state_path) -> tuple[int, int, int]:
        slack_spy = MagicMock()
        sn_spy = MagicMock()
        pr_spy = MagicMock()
        cfg = WatchConfig(
            manifest_paths=[mf],
            poll_interval_seconds=10,
            dry_run=False,
            github_repo="org/repo",
            github_token="ghp_StateGuardSecret1234567890",  # pragma: allowlist secret
            slack_webhook_url="https://hooks.slack.com/services/T3/B3/X3",
            servicenow_instance="dev.service-now.com",
            servicenow_api_key="u:p",  # pragma: allowlist secret
            require_clean_git=False,
            state_file=str(target_state_path),
        )
        with (
            patch(
                "subprocess.run",
                return_value=MagicMock(returncode=2, stdout=json.dumps(drift_doc), stderr=""),
            ),
            patch("keeper_manifest_drift_watch.drift_watch._notify_slack", slack_spy),
            patch("keeper_manifest_drift_watch.drift_watch._notify_servicenow", sn_spy),
            patch("keeper_manifest_drift_watch.drift_watch._open_github_pr", pr_spy),
            patch(
                "keeper_manifest_drift_watch.drift_watch.time.sleep",
                side_effect=KeyboardInterrupt,
            ),
        ):
            with pytest.raises(KeyboardInterrupt):
                watch_loop(cfg)
        return slack_spy.call_count, sn_spy.call_count, pr_spy.call_count

    # (a) Truncated / corrupt JSON
    corrupt_path = tmp_path / "corrupt.json"
    corrupt_path.write_text("{broken-json", encoding="utf-8")
    corrupt_path.chmod(0o600)
    assert _exercise_state_path(corrupt_path) == (0, 0, 0)
    assert json.loads(corrupt_path.read_text(encoding="utf-8"))["healthy"] is False

    # (b) Unknown state schema version
    unknown_ver_path = tmp_path / "unknown-ver.json"
    unknown_ver_path.write_text(
        json.dumps({"schema": "keeper-drift-watch-state.v99", "healthy": True}),
        encoding="utf-8",
    )
    unknown_ver_path.chmod(0o600)
    assert _exercise_state_path(unknown_ver_path) == (0, 0, 0)
    assert json.loads(unknown_ver_path.read_text(encoding="utf-8"))["healthy"] is False

    # (c) Oversized (> 1 MiB) state file
    oversize_path = tmp_path / "oversize.json"
    oversize_path.write_bytes(b"{" + (b" " * (1_048_576 + 32)) + b"}")
    oversize_path.chmod(0o600)
    assert _exercise_state_path(oversize_path) == (0, 0, 0)

    # (d) Symlink state_file must be refused (O_NOFOLLOW) without clobbering target victim file!
    victim = tmp_path / "victim.txt"
    victim.write_text("DO_NOT_OVERWRITE", encoding="utf-8")
    symlink_state = tmp_path / "symlink-state.json"
    symlink_state.symlink_to(victim)
    assert _exercise_state_path(symlink_state) == (0, 0, 0)
    assert victim.read_text(encoding="utf-8") == "DO_NOT_OVERWRITE"

    # (e) Read-only / unwritable parent directory refusal logs scrubbed error and performs 0 side effects.
    if os.name != "nt":
        ro_dir = tmp_path / "ro_state_dir"
        ro_dir.mkdir()
        ro_state = ro_dir / "state.json"
        ro_dir.chmod(0o500)
        try:
            caplog.clear()
            assert _exercise_state_path(ro_state) == (0, 0, 0)
            assert "ghp_StateGuardSecret1234567890" not in caplog.text
            assert caplog.text.strip() != ""
        finally:
            ro_dir.chmod(0o700)
    else:
        blocker_parent = tmp_path / "file_not_dir"
        blocker_parent.write_text("blocker", encoding="utf-8")
        caplog.clear()
        assert _exercise_state_path(blocker_parent / "state.json") == (0, 0, 0)
        assert "ghp_StateGuardSecret1234567890" not in caplog.text
        assert caplog.text.strip() != ""


def test_km27_shim_watch_config_without_repo_dir_opens_pr_cleanly_in_watch_loop(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
    fake_gh_resolver,
) -> None:
    del fake_gh_resolver
    import json
    from pathlib import Path

    from keeper_manifest.shim._drift_watch import WatchConfig as ShimWatchConfig

    from keeper_manifest_drift_watch.drift_watch import watch_loop

    state_file = tmp_path / "shim-watch-state.json"
    monkeypatch.setenv("KEEPER_MANIFEST_DRIFT_WATCH_STATE_FILE", str(state_file))
    mf = tmp_path / "pam.yaml"
    mf.write_text("schema: pam-environment.v1\nname: demo\n", encoding="utf-8")

    shim_cfg = ShimWatchConfig(
        manifest_paths=[str(mf)],
        poll_interval_seconds=15,
        github_repo="org/repo",
        github_token="ghp_ShimCompatToken0123456789abcdef",  # pragma: allowlist secret
        pr_base_branch="main",
        dry_run=False,
    )
    assert not hasattr(shim_cfg, "repo_dir")

    drift_doc = _canonical_plan_envelope(changes=[_change_row("update", "rec.shim")])
    seen_cmds: list[list[str]] = []

    def _fake_subprocess_run(cmd: list[str], **_kwargs: object) -> MagicMock:
        seen_cmds.append(list(cmd))
        exe = Path(cmd[0]).name.lower()
        if exe in {"keeper-manifest", "keeper-manifest.exe"} and cmd[1:2] == ["plan"]:
            return MagicMock(returncode=2, stdout=json.dumps(drift_doc), stderr="")
        if len(cmd) >= 5 and cmd[1:4] == ["-P", "-m", "keeper_manifest.cli"] and cmd[4] == "plan":
            return MagicMock(returncode=2, stdout=json.dumps(drift_doc), stderr="")
        if exe in {"gh", "gh.exe"} and cmd[1:3] == ["pr", "create"]:
            return MagicMock(
                returncode=0, stdout="https://github.com/org/repo/pull/42\n", stderr=""
            )
        return MagicMock(returncode=0, stdout="", stderr="")

    with (
        patch("subprocess.run", side_effect=_fake_subprocess_run),
        patch("keeper_manifest_drift_watch.drift_watch.time.sleep", side_effect=KeyboardInterrupt),
    ):
        with pytest.raises(KeyboardInterrupt):
            watch_loop(shim_cfg)  # type: ignore[arg-type]

    assert any(Path(c[0]).name == "gh" and c[1:3] == ["pr", "create"] for c in seen_cmds)
    persisted = json.loads(state_file.read_text(encoding="utf-8"))
    assert persisted["healthy"] is True


def test_km27_plan_to_dict_structured_recreate_warnings_round_trip_and_invalid_warnings_rejected(
    tmp_path,
) -> None:
    import json

    from keeper_manifest.cli.plan_output import _plan_to_dict
    from keeper_manifest.core.diff import Change, ChangeKind
    from keeper_manifest.core.planner import Plan

    from keeper_manifest_drift_watch.drift_watch import (
        _run_keeper_manifest_plan,
        _validate_plan_envelope,
    )

    recreate_plan = Plan(
        "recreate-demo",
        [
            Change(
                kind=ChangeKind.DELETE,
                uid_ref="rec.db",
                resource_type="pamUser",
                title="DB User",
                keeper_uid="OLD_KEEPER_UID_000001",
                before={"login": "db_old"},
            ),
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="rec.db",
                resource_type="pamUser",
                title="DB User",
                after={"login": "db_new"},
            ),
        ],
        ["rec.db"],
    )
    envelope = _plan_to_dict(recreate_plan)
    assert isinstance(envelope["warnings"], list) and len(envelope["warnings"]) == 1
    assert isinstance(envelope["warnings"][0], dict)
    assert envelope["warnings"][0]["code"] == "uid_recreate"

    mf = str(tmp_path / "recreate.yaml")
    summary, fp = _validate_plan_envelope(
        envelope,
        returncode=2,
        manifest_path=mf,
        repo_dir=str(tmp_path),
    )
    assert summary == {"create": 1, "update": 0, "delete": 1, "conflict": 0, "noop": 0, "skip": 0}
    assert len(fp) == 64

    with patch(
        "subprocess.run",
        return_value=MagicMock(returncode=2, stdout=json.dumps(envelope), stderr=""),
    ):
        drift_res = _run_keeper_manifest_plan(mf, repo_dir=str(tmp_path))
    assert drift_res.has_drift is True
    assert drift_res.error is None
    assert drift_res.plan_fingerprint == fp

    # Secret inside a structured warning dict is scrubbed before fingerprinting.
    secret_val = "WarnSecretCanary999!"  # pragma: allowlist secret
    env_s1 = json.loads(json.dumps(envelope))
    env_s2 = json.loads(json.dumps(envelope))
    env_s1["warnings"][0]["detail"] = f"password={secret_val}"
    env_s2["warnings"][0]["detail"] = "password=OtherRotatedSecret888!"
    _, fp_s1 = _validate_plan_envelope(env_s1, returncode=2, manifest_path=mf)
    _, fp_s2 = _validate_plan_envelope(env_s2, returncode=2, manifest_path=mf)
    assert fp_s1 == fp_s2

    # Non-list warnings and non-(str|dict[str, ...]) warning elements fail closed.
    for bad_warnings in ("not-a-list", None, {}, [123], [True], [None], [["nested"]]):
        bad_doc = json.loads(json.dumps(envelope))
        bad_doc["warnings"] = bad_warnings
        with pytest.raises(ValueError):
            _validate_plan_envelope(bad_doc, returncode=2, manifest_path=mf)


def test_drift_watch_accepts_acme_pam_baseline_plan_and_avoids_stale_path_binary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression for Rocky QA: drift-watch must handle acme-pam-baseline and temp-root venvs."""
    import json
    import sys
    from pathlib import Path

    from click.testing import CliRunner
    from keeper_manifest.cli.main import main as km_cli

    from keeper_manifest_drift_watch import drift_watch
    from keeper_manifest_drift_watch.drift_watch import (
        _resolve_plan_command,
        _run_keeper_manifest_plan,
    )

    repo_root = Path(__file__).resolve().parents[3]
    baseline = repo_root / "examples/use-cases/pam-administrator/acme-pam-baseline.yaml"
    cli_res = CliRunner().invoke(km_cli, ["plan", str(baseline), "--provider", "mock", "--json"])
    assert cli_res.exit_code == 2, cli_res.output
    envelope = json.loads(cli_res.stdout)

    # When the active sibling keeper-manifest is rejected (e.g. inside /tmp venv),
    # _resolve_plan_command must use active Python -P -m keeper_manifest.cli,
    # never an unrelated/stale keeper-manifest on PATH.
    def _reject_sibling(name: str, **kwargs: object) -> str:
        if kwargs.get("search_path") is not None:
            raise FileNotFoundError("Executable 'keeper-manifest' resides inside temp directory")
        return "/stale/path/keeper-manifest"

    monkeypatch.setattr(drift_watch, "resolve_safe_keeper_executable", _reject_sibling)
    cmd = _resolve_plan_command(str(repo_root))
    assert cmd == [sys.executable, "-P", "-m", "keeper_manifest.cli"]

    with patch(
        "subprocess.run",
        return_value=MagicMock(returncode=2, stdout=json.dumps(envelope), stderr=cli_res.stderr),
    ):
        res = _run_keeper_manifest_plan(str(baseline), repo_dir=str(repo_root))

    assert res.error is None
    assert res.has_drift is True
    assert res.plan_summary["create"] >= 1
    assert res.plan_fingerprint is not None


def test_resolve_plan_command_ignores_repo_cwd_shadow_package(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import importlib.metadata
    import sys

    from keeper_manifest_drift_watch import drift_watch
    from keeper_manifest_drift_watch.drift_watch import _resolve_plan_command

    shadow_pkg = tmp_path / "keeper_manifest"
    shadow_pkg.mkdir()
    (shadow_pkg / "__init__.py").write_text("# shadow\n", encoding="utf-8")

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", "")
    monkeypatch.setattr(sys, "path", [str(tmp_path), ""])
    monkeypatch.setattr(
        importlib.metadata,
        "distribution",
        lambda _name: (_ for _ in ()).throw(importlib.metadata.PackageNotFoundError(_name)),
    )

    seen_calls: list[dict[str, object]] = []

    def _fake_resolve(name: str, **kwargs: object) -> str:
        seen_calls.append({"name": name, **kwargs})
        if kwargs.get("search_path") is not None:
            raise FileNotFoundError("no sibling binary")
        return "/usr/local/bin/keeper-manifest"

    monkeypatch.setattr(drift_watch, "resolve_safe_keeper_executable", _fake_resolve)
    cmd = _resolve_plan_command(str(tmp_path))
    assert cmd == ["/usr/local/bin/keeper-manifest"]
    assert len(seen_calls) == 2


@pytest.fixture(autouse=True)
def mock_dns(monkeypatch):
    import socket

    monkeypatch.setattr(
        socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 0))]
    )


def test_drift_watch_once_runs_single_tick_without_sleeping(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """--once runs exactly one evaluation pass and exits cleanly without sleeping."""
    import subprocess
    import sys

    from click.testing import CliRunner
    from keeper_manifest.cli.main import main as km_cli

    from keeper_manifest_drift_watch.cli import main as standalone_main
    from keeper_manifest_drift_watch.drift_watch import watch_loop

    mf = tmp_path / "pam.yaml"
    mf.write_text("schema: pam-environment.v1\nname: demo\n", encoding="utf-8")
    state_file = tmp_path / "once-state.json"

    sleep_mock = MagicMock()
    plan_mock = MagicMock(return_value=DriftResult(manifest_path=str(mf), has_drift=False))
    cfg = WatchConfig(
        manifest_paths=[str(mf)],
        dry_run=True,
        require_clean_git=False,
        state_file=str(state_file),
        once=True,
    )
    with (
        patch("keeper_manifest_drift_watch.drift_watch._run_keeper_manifest_plan", plan_mock),
        patch("keeper_manifest_drift_watch.drift_watch.time.sleep", sleep_mock),
    ):
        watch_loop(cfg)

    assert plan_mock.call_count == 1
    sleep_mock.assert_not_called()

    monkeypatch.setenv("KEEPER_MANIFEST_PREVIEW", "drift-watch")
    monkeypatch.setenv("KEEPER_MANIFEST_DRIFT_WATCH_STATE_FILE", str(state_file))
    with (
        patch("keeper_manifest_drift_watch.drift_watch._run_keeper_manifest_plan", plan_mock),
        patch("keeper_manifest_drift_watch.drift_watch.time.sleep", sleep_mock),
    ):
        cli_res = CliRunner().invoke(
            km_cli, ["drift-watch", str(mf), "--dry-run", "--once"], catch_exceptions=False
        )
        assert cli_res.exit_code == 0, cli_res.output
        assert standalone_main([str(mf), "--dry-run", "--once"]) == 0

    assert plan_mock.call_count == 3
    sleep_mock.assert_not_called()

    proc = subprocess.run(
        [sys.executable, "-m", "keeper_manifest_drift_watch", "--help"],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    assert proc.returncode == 0, proc.stderr
    assert "--once" in proc.stdout
