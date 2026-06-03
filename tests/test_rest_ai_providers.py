"""Offline coverage for REST-backed AI provider adapters."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import click
import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.models_ai_policy import AiPolicyManifestV1
from keeper_manifest.core.models_ai_token import AiTokenManifestV1
from keeper_manifest.core.planner import build_plan
from keeper_manifest.providers.ai_policy_provider import AiPolicyProvider
from keeper_manifest.providers.ai_token_provider import AiTokenProvider


class _Recorder:
    def __init__(self, response: dict[str, Any]) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.response = response

    def __call__(self, endpoint: str, payload: dict[str, Any]) -> dict[str, Any]:
        self.calls.append((endpoint, payload))
        return self.response


def test_ai_policy_provider_plan_and_apply_round_trip_rest_payload(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorder = _Recorder({"configuration": {"policies": []}})
    provider = AiPolicyProvider(endpoint_base="/lab/ai-policy", manifest_name="policy-manifest")
    monkeypatch.setattr(provider, "_rest_post", recorder)
    manifest = AiPolicyManifestV1.model_validate(
        {
            "schema": "keeper-ai-policy.v1",
            "name": "ai-policy",
            "policies": [{"name": "Session guard", "recording_required": True}],
        }
    )

    plan = provider.plan(manifest)
    outcomes = provider.apply_ai_policy_plan(plan, dry_run=False)

    assert [change.kind for change in plan.changes] == [ChangeKind.CREATE]
    assert recorder.calls[0] == (
        "lab/ai-policy",
        {"method": "GET", "family": "keeper-ai-policy.v1"},
    )
    assert recorder.calls[1][0] == "lab/ai-policy"
    assert recorder.calls[1][1]["method"] == "PUT"
    assert recorder.calls[1][1]["family"] == "keeper-ai-policy.v1"
    policy_payload = recorder.calls[1][1]["configuration"]["policies"][0]
    assert policy_payload["name"] == "Session guard"
    assert policy_payload["recording_required"] is True
    assert policy_payload["baseline_window_days"] == 30
    assert outcomes[0].action == "create"
    assert outcomes[0].details["endpoint"] == "lab/ai-policy"


def test_ai_policy_provider_dry_run_skips_endpoint_lookup() -> None:
    provider = AiPolicyProvider()
    plan = build_plan(
        "ai-policy",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="ai-policy.0",
                resource_type="ai_session_policy",
                title="Session guard",
                after={"name": "Session guard"},
            )
        ],
        ["ai-policy.0"],
    )

    outcomes = provider.apply_ai_policy_plan(plan, dry_run=True)

    assert outcomes[0].action == "create"
    assert outcomes[0].details == {
        "dry_run": True,
        "family": "keeper-ai-policy.v1",
    }


def test_ai_token_provider_apply_uses_plan_configuration_when_not_planned(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorder = _Recorder({})
    provider = AiTokenProvider(endpoint_base="keeper/ai-token")
    monkeypatch.setattr(provider, "_rest_post", recorder)
    plan = build_plan(
        "tokens",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="tokens.0",
                resource_type="ai_capability_token",
                title="Build agent",
                after={
                    "name": "Build agent",
                    "agent_uid_ref": "agent.build",
                    "resources": [{"uid_ref": "pam.db", "scope": "read"}],
                },
            )
        ],
        ["tokens.0"],
    )

    outcomes = provider.apply_ai_token_plan(plan, dry_run=False)

    assert recorder.calls == [
        (
            "keeper/ai-token",
            {
                "method": "PUT",
                "family": "ai-token.v1",
                "configuration": {
                    "tokens": [
                        {
                            "name": "Build agent",
                            "agent_uid_ref": "agent.build",
                            "resources": [{"uid_ref": "pam.db", "scope": "read"}],
                        }
                    ]
                },
            },
        )
    ]
    assert outcomes[0].action == "create"
    assert outcomes[0].details["endpoint"] == "keeper/ai-token"


def test_ai_token_provider_plan_missing_endpoint_fails_closed() -> None:
    provider = AiTokenProvider()
    manifest = AiTokenManifestV1.model_validate(
        {
            "schema": "ai-token.v1",
            "name": "tokens",
            "tokens": [{"name": "Build agent", "agent_uid_ref": "agent.build"}],
        }
    )

    with pytest.raises(CapabilityError, match="ai-token.v1 read endpoint is not confirmed"):
        provider.plan(manifest)


def test_cli_commander_provider_routes_ai_token_to_rest_provider() -> None:
    from keeper_manifest.cli.plan_context import _make_provider

    ctx = click.Context(click.Command("apply"))
    ctx.obj = {"provider": "commander"}
    manifest = AiTokenManifestV1.model_validate(
        {
            "schema": "ai-token.v1",
            "name": "tokens",
            "tokens": [{"name": "Build agent", "agent_uid_ref": "agent.build"}],
        }
    )

    provider = _make_provider(ctx, Path("tokens.yaml"), ai_token=manifest)

    assert isinstance(provider, AiTokenProvider)


def test_cli_commander_provider_routes_ai_policy_to_rest_provider() -> None:
    from keeper_manifest.cli.plan_context import _make_provider

    ctx = click.Context(click.Command("apply"))
    ctx.obj = {"provider": "commander"}
    manifest = AiPolicyManifestV1.model_validate(
        {
            "schema": "keeper-ai-policy.v1",
            "name": "policy",
            "policies": [{"name": "Session guard"}],
        }
    )

    provider = _make_provider(ctx, Path("policy.yaml"), ai_policy=manifest)

    assert isinstance(provider, AiPolicyProvider)
