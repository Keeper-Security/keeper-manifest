"""Regression tests for RT-52: RT-29 leading-dash and control/invisible-char shim guards."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest

from keeper_manifest.shim import _adopt, _commands, _drift_watch, _plan_apply, _rehearse
from keeper_manifest.shim._types import ShimCommandResult


@pytest.mark.parametrize(
    "bad",
    ["--skip-audit-verify", " -bad", "a\nb", "a\x00b", "a\u200bb", "a\u202eb"],
)
def test_rt52_adopt_rejects_bad_args(bad: str) -> None:
    opts = _adopt._build_adopt_options(
        dry_run=True,
        auto_approve=False,
        skip_audit_verify=False,
        skip_sha256=False,
        allow_unsigned_artifacts=False,
        suspect_threshold=0,
        verbose=False,
        require_output_signature=False,
        signature_pubkey=bad,
        signature_pubkey_keeper_record=None,
        commander_config=None,
    )
    with pytest.raises(ValueError, match="shim"):
        _adopt._build_adopt_argv(None, Path("run-dir"), opts)


def test_rt52_commands_rehearse_drift_watch_plan_apply_reject_bad_args() -> None:
    fake_cap = lambda args, cb: ShimCommandResult(0, "", "", tuple(args))  # noqa: E731
    with patch("keeper_manifest.shim._commands._capture_direct", side_effect=fake_cap):
        with pytest.raises(ValueError, match="shim"):
            _commands.verify("--help")
        with pytest.raises(ValueError, match="shim"):
            _commands.diff("m.yaml", folder_uid=" --provider")
        with pytest.raises(ValueError, match="not allowed"):
            _commands.report("ksm-usage", ("--output", "/tmp/x"))
        with pytest.raises(ValueError, match="not allowed"):
            _commands.report("ksm-usage", ("--config=/tmp/x",))
        assert _commands.report("ksm-usage", ("--json",)).exit_code == 0

    with patch("keeper_manifest.shim._rehearse._capture_direct", side_effect=fake_cap):
        with pytest.raises(ValueError, match="shim"):
            _rehearse.rehearse_report("run-dir", output="--format")
        with pytest.raises(ValueError, match="shim"):
            _rehearse.rehearse_report("run-dir", output_format="json\n")

    bad_watch = _drift_watch._build_drift_options(
        ["--no-dry-run"],
        interval=60,
        github_repo="org/repo",
        github_token=None,
        pr_base="main",
        dry_run=True,
        slack_webhook=None,
        slack_channel=None,
        servicenow_instance=None,
        servicenow_api_key=None,
        verbose=False,
    )
    with pytest.raises(ValueError, match="shim"):
        _drift_watch._build_watch_argv(bad_watch)

    bad_apply = _plan_apply._ApplyOptions(
        dry_run=True,
        allow_delete=False,
        auto_approve=False,
        allow_plaintext_credentials=False,
        ack_sealed=False,
        provider="mock",
        folder_uid="--override",
    )
    with pytest.raises(ValueError, match="shim"):
        _plan_apply._build_apply_argv(Path("m.yaml"), bad_apply)
