"""Slack approval gate escalation validation."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from keeper_manifest.core.models_slack_gate import SlackApprovalGateManifestV1


def test_auto_approve_without_opt_in_raises() -> None:
    with pytest.raises(
        ValidationError,
        match=("on_timeout: auto_approve requires require_explicit_approval_opt_in: true"),
    ):
        SlackApprovalGateManifestV1.model_validate(
            {
                "schema": "slack-approval-gate.v1",
                "name": "slack",
                "gates": [
                    {
                        "name": "prod",
                        "channel": "CDEMO00000000000",
                        "on_timeout": "auto_approve",
                    }
                ],
            }
        )


def test_auto_approve_with_opt_in_passes() -> None:
    manifest = SlackApprovalGateManifestV1.model_validate(
        {
            "schema": "slack-approval-gate.v1",
            "name": "slack",
            "gates": [
                {
                    "name": "prod",
                    "channel": "CDEMO00000000000",
                    "on_timeout": "auto_approve",
                    "require_explicit_approval_opt_in": True,
                }
            ],
        }
    )

    assert manifest.gates[0].require_explicit_approval_opt_in is True
