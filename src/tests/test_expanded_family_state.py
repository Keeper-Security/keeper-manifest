"""Family planning must consume observed state, including actual mock writes."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import click
import pytest

from keeper_manifest.cli._dispatch.plan_runner import _dispatch_plan_changes
from keeper_manifest.cli.plan_context import _load_plan_context
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.models_nhi import load_nhi_manifest
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers.mock import MockProvider


def _nhi_doc():
    return {
        "schema": "nhi-agent.v1",
        "resources": [{"uid_ref": "nhi.service", "name": "Service", "type": "service_account"}],
    }


def _load(path: Path, provider, *, provider_name="commander"):
    ctx = click.Context(click.Command("plan"), obj={"provider": provider_name})
    bundle = _load_plan_context(ctx, path, make_provider=lambda *args, **kwargs: provider)
    changes, _ = _dispatch_plan_changes(ctx, path, bundle, allow_delete=False)
    return changes


def test_nhi_cli_dispatch_consumes_provider_readback(tmp_path: Path) -> None:
    doc = _nhi_doc()
    path = tmp_path / "nhi.json"
    path.write_text(json.dumps(doc))
    observed = load_nhi_manifest(doc).resources[0].model_dump(exclude_none=True)
    calls = []

    class Provider:
        def discover_nhi(self, manifest):
            calls.append(manifest)
            return {"resources": [{**observed, "keeper_uid": "OBSERVED"}]}

    changes = _load(path, Provider())
    assert len(calls) == 1
    assert [c.kind for c in changes] == [ChangeKind.NOOP]
    assert changes[0].keeper_uid == "OBSERVED"


def test_nhi_mock_apply_retains_state_for_replan_and_scope(tmp_path: Path) -> None:
    path = tmp_path / "nhi.json"
    path.write_text(json.dumps(_nhi_doc()))
    provider = MockProvider("nhi")
    changes = _load(path, provider, provider_name="mock")
    provider.apply_nhi_plan(Plan("nhi", changes, ["nhi.service"]))
    replanned = _load(path, provider, provider_name="mock")
    assert [c.kind for c in replanned] == [ChangeKind.NOOP]
    other = tmp_path / "other.json"
    other.write_text(path.read_text())
    assert [c.kind for c in _load(other, provider, provider_name="mock")] == [ChangeKind.CREATE]


FAMILIES = [
    ("ai-agent.v1", "apply_ai_agent_plan"),
    ("agentic-skill-policy.v1", "apply_agentic_skill_policy_plan"),
    ("agent-memory-policy.v1", "apply_agent_memory_policy_plan"),
    ("mcp-server-allowlist.v1", "apply_mcp_allowlist_plan"),
    ("ai-act-profile.v1", "apply_ai_act_plan"),
    ("keeper-ai-policy.v1", "apply_ai_policy_plan"),
    ("ai-token.v1", "apply_ai_token_plan"),
    ("cmmc-profile.v1", "apply_cmmc_plan"),
    ("dora-profile.v1", "apply_dora_plan"),
    ("pqc-policy.v1", "apply_pqc_plan"),
    ("itsm-approval-gate.v1", "apply_itsm_gate_plan"),
    ("slack-approval-gate.v1", "apply_slack_gate_plan"),
    ("mcp-secrets-binding.v1", "apply_mcp_binding_plan"),
    ("spiffe-binding.v1", "apply_spiffe_plan"),
    ("ai-agent-trust-chain.v1", "apply_trust_chain_plan"),
    ("db-access-policy.v1", "apply_db_access_plan"),
    ("pipeline-ephemeral-environment.v1", "apply_pipeline_env_plan"),
    ("cloud-jit.v1", "apply_cloud_jit_plan"),
    ("compliance-bundle.v1", "apply_compliance_m_plan"),
    ("cspm-remediation.v1", "apply_cspm_plan"),
    ("continuous-evidence-stream.v1", "apply_evidence_stream_plan"),
    ("secret-scanner-bridge.v1", "apply_secret_scanner_plan"),
    ("device-approval.v1", "apply_device_approval_plan"),
    ("keeper-automator.v1", "apply_automator_plan"),
    ("keeper-agent-kit.v1", "apply_agent_kit_m_plan"),
]


@pytest.mark.parametrize("family,method", FAMILIES)
def test_mock_family_writes_are_observed_and_manifest_scoped(
    family, method, tmp_path, monkeypatch
) -> None:
    monkeypatch.chdir(tmp_path)
    provider = MockProvider("scope")
    change = Change(
        ChangeKind.CREATE, "row", "nhi_agent", "Row", after={"uid_ref": "row", "name": "original"}
    )
    getattr(provider, method)(Plan("scope", [change], ["row"]))
    source = SimpleNamespace(model_dump=lambda **kwargs: {"schema": family})
    snapshot = provider.family_state_snapshot(source, manifest_name="scope")
    assert snapshot["resources"][0]["name"] == "original"
    assert provider.family_state_snapshot(source, manifest_name="different") == {}


def test_nhi_mock_update_and_delete_change_actual_retained_state() -> None:
    provider = MockProvider("scope")
    source = SimpleNamespace(model_dump=lambda **kwargs: {"schema": "nhi-agent.v1"})
    create = Change(
        ChangeKind.CREATE, "row", "nhi_agent", "Row", after={"uid_ref": "row", "name": "original"}
    )
    provider.apply_nhi_plan(Plan("scope", [create], ["row"]))
    update = Change(ChangeKind.UPDATE, "row", "nhi_agent", "Row", after={"name": "changed"})
    provider.apply_nhi_plan(Plan("scope", [update], ["row"]))
    assert (
        provider.family_state_snapshot(source, manifest_name="scope")["resources"][0]["name"]
        == "changed"
    )
    deleted = provider.apply_nhi_plan(
        Plan("scope", [Change(ChangeKind.DELETE, "row", "nhi_agent", "Row")], ["row"])
    )
    assert deleted[0].action == "delete"
    assert provider.family_state_snapshot(source, manifest_name="scope") == {}


@pytest.mark.parametrize(
    "attr,method",
    [
        ("ai_policy", "discover_ai_policy_configuration"),
        ("ai_token", "discover_ai_token_configuration"),
    ],
)
def test_rest_family_discovery_uses_actual_configuration_api(attr, method) -> None:
    from keeper_manifest.cli._dispatch.live_state import discover_family_states

    calls = []
    provider = SimpleNamespace(**{method: lambda: calls.append(method) or {"observed": []}})
    snapshots = discover_family_states(
        provider,
        SimpleNamespace(**{attr: object()}),
        provider_name="commander",
        manifest_name="scope",
    )
    assert snapshots[attr] == {"observed": []}
    assert calls == [method]


@pytest.mark.parametrize(
    "attr", ["agent_memory_policy", "trust_chain", "pqc", "agent_kit_m", "pipeline_env", "spiffe"]
)
def test_native_unsupported_bridge_refuses_during_discovery_before_apply(attr):
    from keeper_manifest.cli._dispatch.live_state import FAMILY_DISCOVERY, discover_family_states
    from keeper_manifest.core.errors import CapabilityError

    slots = SimpleNamespace(**{attr: SimpleNamespace()})
    provider = SimpleNamespace(**{FAMILY_DISCOVERY[attr]: lambda manifest: {}})
    with pytest.raises(CapabilityError, match="unsupported|readback|Roadmap"):
        discover_family_states(provider, slots, provider_name="commander", manifest_name="mine")


def test_mock_owned_policy_artifact_removal_is_observed_as_delete():
    from keeper_manifest.core.mcp_allowlist_diff import compute_mcp_allowlist_diff
    from keeper_manifest.core.models_mcp_allowlist import McpAllowlistManifest

    manifest = McpAllowlistManifest.model_validate(
        {
            "name": "mine",
            "servers": [
                {
                    "uid_ref": "server",
                    "name": "Server",
                    "server_uri": "example",
                    "transport": "stdio",
                }
            ],
        }
    )
    provider = MockProvider("mine")
    initial = compute_mcp_allowlist_diff(manifest, None, manifest_name="mine")
    provider.apply_mcp_allowlist_plan(Plan("mine", initial))
    live = provider.family_state_snapshot(manifest, manifest_name="mine")
    empty = McpAllowlistManifest.model_validate({"name": "mine", "servers": []})
    changes = compute_mcp_allowlist_diff(empty, live, manifest_name="mine", allow_delete=True)
    assert len(changes) == 1 and changes[0].kind is ChangeKind.DELETE


def test_a2_10_ai_policy_and_token_configuration_wired_on_workflow_epm_and_live_state(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.cli._dispatch.live_state import discover_family_states
    from keeper_manifest.providers._commander_handlers.workflow_epm import WorkflowEpmHandler
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    # 1) WorkflowEpmHandler and CommanderCliProvider expose *_configuration methods with manifest fallback.
    handler = WorkflowEpmHandler(
        get_keeper_params=object,
        with_keeper_session_refresh=lambda fn: fn(),
        get_manifest_source=lambda: {"tokens": []},
        get_workflow_apply_result=dict,
        set_workflow_apply_result=lambda _v: None,
        discover=list,
        apply_role_enforcements=lambda *_a, **_kw: [],
        ensure_commander_version=lambda: None,
    )
    seen_policy: list[object] = []
    seen_token: list[object] = []
    monkeypatch.setattr(
        handler,
        "discover_ai_policy",
        lambda src: seen_policy.append(src) or {"policies": [{"name": "p1"}]},
    )
    monkeypatch.setattr(
        handler,
        "discover_ai_token",
        lambda src: seen_token.append(src) or {"tokens": [{"name": "t1"}]},
    )
    assert hasattr(handler, "discover_ai_policy_configuration")
    assert hasattr(handler, "discover_ai_token_configuration")
    assert handler.discover_ai_policy_configuration() == {"policies": [{"name": "p1"}]}
    assert handler.discover_ai_token_configuration() == {"tokens": [{"name": "t1"}]}
    assert seen_policy == [{"tokens": []}]
    assert seen_token == [{"tokens": []}]

    cli_provider = CommanderCliProvider.__new__(CommanderCliProvider)
    monkeypatch.setattr(cli_provider, "_workflow_epm_handler", lambda: handler)
    pol_manifest = {"policies": [{"name": "explicit-pol"}]}
    tok_manifest = {"tokens": [{"name": "explicit-tok"}]}
    snapshots = discover_family_states(
        cli_provider,
        SimpleNamespace(ai_policy=pol_manifest, ai_token=tok_manifest),
        provider_name="commander",
        manifest_name="scope",
    )
    assert snapshots["ai_policy"] == {"policies": [{"name": "p1"}]}
    assert snapshots["ai_token"] == {"tokens": [{"name": "t1"}]}
    assert seen_policy[-1] is pol_manifest
    assert seen_token[-1] is tok_manifest

    # 2) live_state.py falls back cleanly to short names discover_ai_policy / discover_ai_token.
    short_calls: list[tuple[str, object]] = []
    short_provider = SimpleNamespace(
        discover_ai_policy=lambda m: short_calls.append(("pol", m)) or {"policies": []},
        discover_ai_token=lambda m: short_calls.append(("tok", m)) or {"tokens": []},
    )
    fallback_snaps = discover_family_states(
        short_provider,
        SimpleNamespace(ai_policy=pol_manifest, ai_token=tok_manifest),
        provider_name="commander",
        manifest_name="scope",
    )
    assert fallback_snaps == {"ai_policy": {"policies": []}, "ai_token": {"tokens": []}}
    assert short_calls == [("pol", pol_manifest), ("tok", tok_manifest)]
