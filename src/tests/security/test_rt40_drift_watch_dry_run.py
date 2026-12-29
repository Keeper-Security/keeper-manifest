"""Security regression tests for RT-40 (drift-watch dry_run suppresses outbound alerts)."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from keeper_manifest_drift_watch import drift_watch as dw


def test_rt40_dry_run_skips_slack_servicenow_and_github_pr() -> None:
    cfg = dw.WatchConfig(
        manifest_paths=["a.yaml"],
        dry_run=True,
        slack_webhook_url="https://hooks.slack.com/services/T/B/X",
        servicenow_instance="dev1.service-now.com",
        servicenow_api_key="user:pass",  # pragma: allowlist secret
        github_repo="owner/repo",
        github_token="tok",  # pragma: allowlist secret
    )
    fake_drift = dw.DriftResult(
        manifest_path="a.yaml",
        has_drift=True,
        plan_summary={"create": 1, "update": 0, "delete": 0, "conflict": 0, "noop": 0},
        plan_fingerprint="fp123",
    )
    calls: list[str] = []
    with (
        patch.object(dw, "_resolve_state_file_path", return_value=MagicMock()),
        patch.object(
            dw,
            "_load_watch_state",
            return_value=(
                {"schema": dw.DRIFT_WATCH_STATE_SCHEMA, "healthy": True, "manifests": {}},
                None,
            ),
        ),
        patch.object(dw, "_save_watch_state", return_value=True),
        patch.object(dw, "_run_keeper_manifest_plan", return_value=fake_drift),
        patch.object(dw, "_notify_slack", side_effect=lambda *a: calls.append("slack") or True),
        patch.object(
            dw, "_notify_servicenow", side_effect=lambda *a: calls.append("servicenow") or "INC1"
        ),
        patch.object(
            dw, "_open_github_pr", side_effect=lambda *a: calls.append("github_pr") or "https://pr"
        ),
        patch("time.sleep", side_effect=StopIteration),
    ):
        try:
            dw.watch_loop(cfg)
        except StopIteration:
            pass
    assert calls == []
