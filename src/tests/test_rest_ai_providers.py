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


def test_a2_05_ai_token_and_policy_providers_hydrate_cold_vault_and_wrap_command_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sys
    import types

    from keepercommander.error import CommandError
    from keepercommander.params import KeeperParams

    monkeypatch.delenv("KEEPER_MANIFEST_KEEPER_AI_TOKEN_ENDPOINT_BASE", raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_KEEPER_AI_TOKEN_READ_ENDPOINT", raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_KEEPER_AI_TOKEN_WRITE_ENDPOINT", raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_KEEPER_AI_POLICY_ENDPOINT_BASE", raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_KEEPER_AI_POLICY_READ_ENDPOINT", raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_KEEPER_AI_POLICY_WRITE_ENDPOINT", raising=False)

    from keepercommander.params import RecordOwner

    cold_tok_params = KeeperParams()
    cold_tok_params.session_token = "ai-tok-cold-session"  # pragma: allowlist secret
    tok_app_uid = "AAAAAAAAAAAAAAAAAAAAAA"
    tok_syncs: list[object] = []

    def sync_tok(p: KeeperParams) -> None:
        tok_syncs.append(p)
        p.record_cache[tok_app_uid] = {
            "record_uid": tok_app_uid,
            "version": 5,
            "data_unencrypted": b'{"type":"app","title":"Build agent"}',
            "revision": 1,
        }
        p.record_owner_cache[tok_app_uid] = RecordOwner(True, b"self")

    monkeypatch.setattr("keepercommander.api.sync_down", sync_tok)

    tok_provider = AiTokenProvider(
        manifest_source={"tokens": [{"name": "Build agent", "ksm_app_uid": tok_app_uid}]}
    )
    monkeypatch.setattr(tok_provider, "_get_keeper_params", lambda: cold_tok_params)
    live_tokens = tok_provider.discover_ai_token_configuration()
    assert len(tok_syncs) == 1
    assert len(live_tokens["tokens"]) == 1

    # Populated cache skips redundant sync_down.
    tok_syncs.clear()
    tok_provider.discover_ai_token_configuration()
    assert tok_syncs == []

    # KSMCommand.add_client CommandError fails closed with redacted message & suppressed cause.
    canary = "d" * 32  # pragma: allowlist secret

    class FailingKSM:
        @staticmethod
        def get_app_record(p: Any, uid: str) -> Any:
            return p.record_cache.get(uid)

        @staticmethod
        def get_app_info(p: Any, uid: str) -> list[Any]:
            return [types.SimpleNamespace(appRecordUid=uid, clients=[])]

        @staticmethod
        def add_client(*_a: Any, **_kw: Any) -> None:
            raise CommandError("secrets-manager", f"token={canary} failed")

    fake_ksm = types.ModuleType("keepercommander.commands.ksm")
    fake_ksm.KSMCommand = FailingKSM  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.ksm", fake_ksm)

    tok_plan = build_plan(
        "tokens",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="tokens.0",
                resource_type="ai_capability_token",
                title="Build agent",
                after={"name": "Build agent", "ksm_app_uid": tok_app_uid},
            )
        ],
        ["tokens.0"],
    )
    with pytest.raises(CapabilityError) as tok_exc:
        tok_provider.apply_ai_token_plan(tok_plan, dry_run=False)
    assert tok_exc.value.__cause__ is None
    assert canary not in str(tok_exc.value)

    # AiPolicyProvider PAM DAG fallback hydrates cold vault once and wraps CommandError.
    cold_pol_params = KeeperParams()
    cold_pol_params.session_token = "ai-pol-cold-session"  # pragma: allowlist secret
    pol_syncs: list[object] = []

    def sync_pol(p: KeeperParams) -> None:
        pol_syncs.append(p)
        p.record_cache["RES_1"] = {"record_uid": "RES_1"}

    monkeypatch.setattr("keepercommander.api.sync_down", sync_pol)

    fake_ai_settings = types.ModuleType("keepercommander.commands.pam_import.keeper_ai_settings")
    fake_ai_settings.get_resource_keeper_ai_settings = (  # type: ignore[attr-defined]
        lambda p, res_uid, _cfg_uid: {"enabled": True} if res_uid in p.record_cache else {}
    )
    fake_ai_settings.set_resource_keeper_ai_settings = (  # type: ignore[attr-defined]
        lambda *_a, **_kw: (_ for _ in ()).throw(
            CommandError("pam-ai", f"password={canary} rejected")
        )
    )
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.pam_import.keeper_ai_settings",
        fake_ai_settings,
    )

    pol_provider = AiPolicyProvider(
        manifest_source={
            "policies": [{"name": "Guard", "resource_uid": "RES_1", "config_uid": "CFG_1"}]
        }
    )
    monkeypatch.setattr(pol_provider, "_get_keeper_params", lambda: cold_pol_params)
    live_pol = pol_provider.discover_ai_policy_configuration()
    assert len(pol_syncs) == 1
    assert len(live_pol["policies"]) == 1

    pol_plan = build_plan(
        "ai-policy",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="ai-policy.0",
                resource_type="ai_session_policy",
                title="Guard",
                after={"name": "Guard", "resource_uid": "RES_1", "config_uid": "CFG_1"},
            )
        ],
        ["ai-policy.0"],
    )
    with pytest.raises(CapabilityError) as pol_exc:
        pol_provider.apply_ai_policy_plan(pol_plan, dry_run=False)
    assert isinstance(pol_exc.value.__cause__, CommandError)
    assert canary not in str(pol_exc.value)
