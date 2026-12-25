"""Stored policy artifacts are observable state, never enforcement or desired echoes."""

import json
from types import SimpleNamespace

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    _apply_generic_bridge_plan,
    _discover_from_record_cache,
)


def test_record_presence_does_not_echo_desired_policy():
    provider = SimpleNamespace(
        _folder_uid="SCOPE",
        _get_keeper_params=lambda: SimpleNamespace(
            subfolder_record_cache={"SCOPE": {"UID"}},
            record_cache={
                "UID": {
                    "data_unencrypted": json.dumps(
                        {"type": "login", "title": "unrelated", "custom": []}
                    )
                }
            },
        ),
    )
    source = {
        "schema": "agentic-skill-policy.v1",
        "name": "mine",
        "policies": [{"uid_ref": "UID", "name": "Desired", "enabled": True}],
    }
    with pytest.raises(CapabilityError, match="ownership|readback"):
        _discover_from_record_cache(provider, source, "policies", ("uid_ref",))


def test_policy_discovery_reads_stored_payload_instead_of_desired():
    artifact = {
        "manager": "keeper-pam-declarative",
        "version": "1",
        "family": "agentic-skill-policy.v1",
        "manifest": "mine",
        "target_mc": "",
        "uid_ref": "rule",
        "payload": {"uid_ref": "rule", "name": "Stored", "enabled": False},
        "enforcement": False,
    }
    cache = {
        "UID": {
            "data_unencrypted": json.dumps(
                {
                    "type": "login",
                    "custom": [
                        {"label": "keeper_manifest_policy", "value": [json.dumps(artifact)]}
                    ],
                }
            )
        }
    }
    provider = SimpleNamespace(
        _folder_uid="SCOPE",
        _get_keeper_params=lambda: SimpleNamespace(
            record_cache=cache,
            subfolder_record_cache={"SCOPE": set(cache)},
            folder_cache={
                "SCOPE": SimpleNamespace(
                    uid="SCOPE", name="Scope", parent_uid="", type="user_folder"
                )
            },
            record_owner_cache={uid: SimpleNamespace(owner=True) for uid in cache},
        ),
    )
    source = {
        "schema": "agentic-skill-policy.v1",
        "name": "mine",
        "policies": [{"uid_ref": "rule", "name": "Desired", "enabled": True}],
    }
    result = _discover_from_record_cache(provider, source, "policies", ("uid_ref",))
    assert result["policies"][0]["name"] == "Stored"
    assert result["policies"][0]["enabled"] is False
    assert result["policies"][0]["keeper_uid"] == "UID"
    source["name"] = "other"
    assert _discover_from_record_cache(provider, source, "policies", ("uid_ref",)) == {}


@pytest.mark.parametrize(
    "family",
    ["agent-memory-policy.v1", "ai-agent-trust-chain.v1", "pqc-policy.v1", "keeper-agent-kit.v1"],
)
def test_roadmap_apply_refuses_before_any_writes(family):
    change = Change(
        ChangeKind.CREATE, "rule", "policy", "Rule", after={"webhook": "https://example.test"}
    )
    with pytest.raises(CapabilityError, match="unsupported|Roadmap"):
        _apply_generic_bridge_plan(SimpleNamespace(), Plan("mine", [change]), family=family)


def test_policy_artifact_crud_readback_and_ownership(monkeypatch):
    import keeper_manifest.providers._commander_mixins.policy_artifacts as module

    params = SimpleNamespace(
        record_cache={},
        subfolder_record_cache={"SCOPE": set()},
        folder_cache={
            "SCOPE": SimpleNamespace(uid="SCOPE", name="Scope", parent_uid="", type="user_folder")
        },
        record_owner_cache={},
    )
    records = {}

    class Record:
        def __init__(self):
            self.custom = []

        def load_record_data(self, data):
            self.title = data["title"]

    def persist(params, record, *args):
        records[record.record_uid] = record
        params.subfolder_record_cache["SCOPE"].add(record.record_uid)
        params.record_owner_cache[record.record_uid] = SimpleNamespace(owner=True)
        params.record_cache[record.record_uid] = {
            "data_unencrypted": json.dumps(
                {"custom": [{"label": f.label, "value": f.value} for f in record.custom]}
            )
        }

    vault = SimpleNamespace(
        TypedRecord=Record,
        KeeperRecord=SimpleNamespace(load=lambda p, u: records[u]),
        TypedField=SimpleNamespace(
            new_field=lambda t, v, label: SimpleNamespace(type=t, value=[v], label=label)
        ),
    )
    modules = {
        "keepercommander.vault": vault,
        "keepercommander.record_management": SimpleNamespace(
            add_record_to_folder=persist, update_record=persist
        ),
        "keepercommander.api": SimpleNamespace(sync_down=lambda p: None),
        "keepercommander.utils": SimpleNamespace(
            generate_uid=lambda: "UID", generate_aes_key=lambda: b"key"
        ),
    }
    monkeypatch.setattr(module.importlib, "import_module", lambda name: modules[name])
    provider = SimpleNamespace(
        _folder_uid="SCOPE",
        _get_keeper_params=lambda: params,
        _run_cmd=lambda args: params.record_cache.pop(args[-1]),
    )
    family = "agentic-skill-policy.v1"
    source = {
        "schema": family,
        "name": "mine",
        "policies": [{"uid_ref": "rule", "name": "Desired"}],
    }
    created = module.apply(
        provider,
        Plan(
            "mine",
            [
                Change(
                    ChangeKind.CREATE,
                    "rule",
                    "policy",
                    "Title",
                    after={"uid_ref": "rule", "name": "Stored", "enabled": False},
                )
            ],
        ),
        family,
        False,
    )
    assert created[0].keeper_uid == "UID" and created[0].details["enforcement"] is False
    row = module.discover(provider, source, "policies", ("uid_ref",))["policies"][0]
    assert row["name"] == "Stored" and row["enabled"] is False
    module.apply(
        provider,
        Plan(
            "mine",
            [
                Change(
                    ChangeKind.UPDATE,
                    "rule",
                    "policy",
                    "Title",
                    keeper_uid="UID",
                    after={"enabled": True},
                )
            ],
        ),
        family,
        False,
    )
    assert (
        module.discover(provider, source, "policies", ("uid_ref",))["policies"][0]["enabled"]
        is True
    )
    delete = Change(ChangeKind.DELETE, "rule", "policy", "Title", keeper_uid="UID")
    with pytest.raises(CapabilityError, match="allow-delete"):
        module.apply(provider, Plan("mine", [delete]), family, False)
    with pytest.raises(CapabilityError, match="ownership"):
        module.apply(provider, Plan("other", [delete], allow_delete=True), family, False)
    module.apply(provider, Plan("mine", [delete], allow_delete=True), family, False)
    assert not params.record_cache


@pytest.mark.parametrize(
    "method", ["apply_pipeline_env_plan", "apply_spiffe_plan", "apply_nhi_plan"]
)
@pytest.mark.parametrize("kind", [ChangeKind.UPDATE, ChangeKind.DELETE])
def test_bridge_unsupported_lifecycle_refuses_before_creating_clients(method, kind):
    from keeper_manifest.providers._commander_mixins import workflow_epm_bridges as bridges

    plan = Plan(
        "mine",
        [
            Change(ChangeKind.CREATE, "first", "rule", "First", after={"name": "First"}),
            Change(kind, "existing", "rule", "Existing", after={"name": "Existing"}),
        ],
    )
    with pytest.raises(CapabilityError, match="lifecycle|readback|unsupported"):
        getattr(bridges, method)(SimpleNamespace(), plan)


def test_artifact_discovery_is_declared_folder_scoped():
    from keeper_manifest.core.metadata import MANAGER_NAME, MARKER_VERSION

    marker = {
        "manager": MANAGER_NAME,
        "version": MARKER_VERSION,
        "family": "agentic-skill-policy.v1",
        "manifest": "mine",
        "target_mc": "",
        "uid_ref": "rule",
        "payload": {"uid_ref": "rule", "name": "Actual"},
        "enforcement": False,
    }
    cached = {
        "data_unencrypted": json.dumps(
            {"custom": [{"label": "keeper_manifest_policy", "value": [json.dumps(marker)]}]}
        )
    }
    params = SimpleNamespace(
        record_cache={"IN": cached, "OUT": cached},
        subfolder_record_cache={"SCOPE": {"IN"}, "OTHER": {"OUT"}},
        folder_cache={
            "SCOPE": SimpleNamespace(uid="SCOPE", name="Scope", parent_uid="", type="user_folder")
        },
        record_owner_cache={"IN": SimpleNamespace(owner=True), "OUT": SimpleNamespace(owner=True)},
    )
    provider = SimpleNamespace(_folder_uid="SCOPE", _get_keeper_params=lambda: params)
    source = {
        "schema": "agentic-skill-policy.v1",
        "name": "mine",
        "policies": [{"uid_ref": "rule", "name": "Desired"}],
    }
    live = _discover_from_record_cache(provider, source, "policies", ("uid_ref",))
    assert [row["keeper_uid"] for row in live["policies"]] == ["IN"]


@pytest.mark.parametrize(
    "family,document",
    [
        (
            "agentic-skill-policy.v1",
            {
                "name": "mine",
                "skills": [
                    {"uid_ref": "rule", "name": "Skill", "skill_id": "skill", "platform": "codex"}
                ],
            },
        ),
        (
            "mcp-server-allowlist.v1",
            {
                "name": "mine",
                "servers": [
                    {
                        "uid_ref": "rule",
                        "name": "Server",
                        "server_uri": "example",
                        "transport": "stdio",
                    }
                ],
            },
        ),
        (
            "secret-scanner-bridge.v1",
            {
                "name": "mine",
                "repos": ["acme/repo"],
                # pragma: allowlist nextline secret - Secret-type enum and mock Keeper reference metadata.
                "mappings": [{"secret_type": "token", "keeper_uid_ref": "token"}],
            },
        ),
        ("cspm-remediation.v1", {"name": "mine"}),
    ],
)
def test_actual_policy_family_model_apply_discover_diff_roundtrip(monkeypatch, family, document):
    import keeper_manifest.providers._commander_mixins.policy_artifacts as module
    from keeper_manifest.core.agentic_skill_policy_diff import compute_agentic_skill_policy_diff
    from keeper_manifest.core.cspm_diff import compute_cspm_diff
    from keeper_manifest.core.mcp_allowlist_diff import compute_mcp_allowlist_diff
    from keeper_manifest.core.models_agentic_skill_policy import AgenticSkillPolicyManifest
    from keeper_manifest.core.models_cspm import CspmRemediationManifestV1
    from keeper_manifest.core.models_mcp_allowlist import McpAllowlistManifest
    from keeper_manifest.core.models_secret_scanner import SecretScannerBridgeManifestV1
    from keeper_manifest.core.secret_scanner_diff import compute_secret_scanner_diff
    from keeper_manifest.providers._commander_mixins import workflow_epm_bridges as bridges

    routes = {
        "agentic-skill-policy.v1": (
            AgenticSkillPolicyManifest,
            compute_agentic_skill_policy_diff,
            bridges.discover_agentic_skill_policy,
            "skills",
        ),
        "mcp-server-allowlist.v1": (
            McpAllowlistManifest,
            compute_mcp_allowlist_diff,
            bridges.discover_mcp_allowlist,
            "servers",
        ),
        "secret-scanner-bridge.v1": (
            SecretScannerBridgeManifestV1,
            compute_secret_scanner_diff,
            bridges.discover_secret_scanner,
            "repos",
        ),
        "cspm-remediation.v1": (
            CspmRemediationManifestV1,
            compute_cspm_diff,
            bridges.discover_cspm,
            "webhook",
        ),
    }
    model, diff, discover, block = routes[family]
    manifest = model.model_validate({"schema": family, **document})
    params = SimpleNamespace(
        record_cache={},
        subfolder_record_cache={"SCOPE": set()},
        folder_cache={
            "SCOPE": SimpleNamespace(uid="SCOPE", name="Scope", parent_uid="", type="user_folder")
        },
        record_owner_cache={},
    )
    records = {}

    class Record:
        def __init__(self):
            self.custom = []

        def load_record_data(self, data):
            self.title = data["title"]

    def persist(params, record, *args):
        records[record.record_uid] = record
        params.subfolder_record_cache["SCOPE"].add(record.record_uid)
        params.record_owner_cache[record.record_uid] = SimpleNamespace(owner=True)
        params.record_cache[record.record_uid] = {
            "data_unencrypted": json.dumps(
                {"custom": [{"label": f.label, "value": f.value} for f in record.custom]}
            )
        }

    modules = {
        "keepercommander.vault": SimpleNamespace(
            TypedRecord=Record,
            KeeperRecord=SimpleNamespace(load=lambda p, u: records[u]),
            TypedField=SimpleNamespace(
                new_field=lambda t, v, label: SimpleNamespace(type=t, value=[v], label=label)
            ),
        ),
        "keepercommander.record_management": SimpleNamespace(
            add_record_to_folder=persist, update_record=persist
        ),
        "keepercommander.api": SimpleNamespace(sync_down=lambda p: None),
        "keepercommander.utils": SimpleNamespace(
            generate_uid=lambda: "UID" + str(len(records)), generate_aes_key=lambda: b"key"
        ),
    }
    original = module.importlib.import_module
    monkeypatch.setattr(
        module.importlib,
        "import_module",
        lambda name: modules[name] if name in modules else original(name),
    )
    provider = SimpleNamespace(_folder_uid="SCOPE", _get_keeper_params=lambda: params)
    initial = diff(manifest, {}, manifest_name="mine")
    assert initial and all(c.kind is ChangeKind.CREATE for c in initial)
    module.apply(provider, Plan("mine", initial), family, False)
    live = discover(provider, manifest)
    replanned = diff(manifest, live, manifest_name="mine")
    assert replanned and all(c.kind is ChangeKind.NOOP for c in replanned)
    assert all(c.keeper_uid for c in replanned)
    if family != "cspm-remediation.v1":
        emptied = model.model_validate({"schema": family, "name": "mine"})
        removed = diff(emptied, live, manifest_name="mine", allow_delete=True)
        assert len(removed) == len(initial) and all(c.kind is ChangeKind.DELETE for c in removed)


def test_mixed_cnapp_artifact_plan_preflights_folder_before_native_writes(monkeypatch):
    from keeper_manifest.providers._commander_mixins import workflow_epm_bridges as bridges

    calls = []
    monkeypatch.setattr(bridges, "_run_commander_verb", lambda *a, **k: calls.append(k))
    provider = SimpleNamespace(
        _get_keeper_params=lambda: SimpleNamespace(record_cache={}),
        _with_keeper_session_refresh=lambda fn: fn(),
    )
    plan = Plan(
        "mine",
        [
            Change(
                ChangeKind.CREATE,
                "config",
                "cspm_cnapp_config",
                "Config",
                after={"network_uid": "NETWORK"},
            ),
            Change(
                ChangeKind.CREATE, "webhook", "cspm_webhook", "Webhook", after={"source": "generic"}
            ),
        ],
    )
    with pytest.raises(CapabilityError, match="folder"):
        bridges.apply_cspm_plan(provider, plan)
    assert not calls


@pytest.mark.parametrize("family", ["secret-scanner-bridge.v1", "cspm-remediation.v1"])
def test_artifact_family_unknown_target_mc_never_drops_tenant_intent(family):
    from pydantic import ValidationError

    from keeper_manifest.core.models_cspm import CspmRemediationManifestV1
    from keeper_manifest.core.models_secret_scanner import SecretScannerBridgeManifestV1

    model = (
        SecretScannerBridgeManifestV1
        if family == "secret-scanner-bridge.v1"
        else CspmRemediationManifestV1
    )
    with pytest.raises(ValidationError):
        model.model_validate({"schema": family, "name": "mine", "target_mc": "customer"})
