"""Regression tests for RT-43: secret_scanner_bridge missing/symlink manifest refusal."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest

from keeper_manifest.integrations.secret_scanner_bridge import (
    ScannerBridgeError,
    _scoped_rotation_manifest,
    trigger_rotation,
)


def test_rt43_missing_and_symlink_manifest_fail_closed(tmp_path: Path) -> None:
    missing = tmp_path / "does-not-exist.yaml"
    with pytest.raises(ScannerBridgeError, match="not found"):
        _scoped_rotation_manifest("res.aws-prod-iam", str(missing))

    with patch("subprocess.run") as mock_run:
        res = trigger_rotation("res.aws-prod-iam", manifest_path=str(missing))
    assert res["triggered"] is False
    mock_run.assert_not_called()

    real = tmp_path / "real.yaml"
    real.write_text(
        "schema: rotation-policy.v1\npolicies:\n  - applies_to: [res.aws-prod-iam]\n",
        encoding="utf-8",
    )
    link = tmp_path / "link.yaml"
    link.symlink_to(real)
    with pytest.raises(ScannerBridgeError, match="symlink"):
        _scoped_rotation_manifest("res.aws-prod-iam", str(link))
