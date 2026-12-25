"""Regression tests for live provider, transport, handler, and core diff remediations.

Covers:
- LIVE-02 Part A: Cold-session vault & enterprise hydration (unit-test safe)
- LIVE-02 Part B: WorkflowEpmHandler _folder_uid / _policy_manifest_name / _run_cmd forwarding
- LIVE-04: Automator cold-process circular import, enterprise warmup, error cause, node=None
- LIVE-09: MspHandler.with_mc_context CommandError/warmup wrapping vs callback passthrough
- COR-01: jit-access.v1 fail-closed live state on commander/service vs MockProvider
- COR-08: keeper-ksm.v1 hyphen vs underscore shared-folder ref reconciliation
- COR-14: keeper-siem.v1 preflight refusal of unsupported controls & supported mappings
- COR-02: VaultHandler folder deletion emptiness verification before forced rmdir
"""

from __future__ import annotations

import json
import subprocess
import sys
import types
from collections.abc import Mapping
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

import keeper_manifest.providers.commander_cli as commander_cli
from keeper_manifest.cli._dispatch.live_state import discover_family_states
from keeper_manifest.cli.family_plan_builders import (
    _build_jit_policy_changes,
    _jit_apply_order,
    _jit_binding_payload,
)
from keeper_manifest.core import Change, ChangeKind, Plan, build_plan
from keeper_manifest.core.domains.integrations.models_siem import (
    SIEM_FAMILY,
)
from keeper_manifest.core.domains.ksm.ksm_diff import compute_ksm_diff
from keeper_manifest.core.domains.ksm.models_ksm import KsmManifestV1
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.models_jit import JitManifestV1
from keeper_manifest.providers._commander_handlers.automator import AutomatorHandler
from keeper_manifest.providers._commander_mixins import policy_artifacts
from keeper_manifest.providers.commander_cli import (
    _VAULT_SHARED_FOLDER_RESOURCE_TYPE,
    CommanderCliProvider,
)
from keeper_manifest.providers.commander_service import CommanderServiceProvider
from keeper_manifest.providers.mock import MockProvider

REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_cli_provider(
    monkeypatch: pytest.MonkeyPatch,
    *,
    folder_uid: str | None = "FOLDER_SCOPE",
) -> CommanderCliProvider:
    monkeypatch.setattr(commander_cli.shutil, "which", lambda _bin: "/usr/bin/keeper")
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    return CommanderCliProvider(folder_uid=folder_uid)


# ---------------------------------------------------------------------------
# 1. LIVE-02 Part A: Cold-session hydration
# ---------------------------------------------------------------------------


def test_live02a_cold_session_workflow_discover_hydrates_vault_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cold KeeperParams (empty folder_cache/root_folder) syncs vault once before WorkflowReadCommand."""
    from keepercommander.params import KeeperParams

    provider = _make_cli_provider(monkeypatch)
    cold_params = KeeperParams()
    cold_params.session_token = "live-session-tok"
    provider._keeper_params = cold_params

    sync_calls: list[Any] = []

    def fake_sync_down(params: Any, **kwargs: Any) -> None:
        sync_calls.append(params)
        params.root_folder = SimpleNamespace(uid="ROOT", subfolders=[])
        params.folder_cache = {"ROOT": params.root_folder}
        params.record_cache = {"REC_WF": {"version": 3}}

    monkeypatch.setattr("keepercommander.api.sync_down", fake_sync_down)

    class FakeWorkflowRead:
        def execute(self, params: Any, **kwargs: Any) -> str:
            # Simulates Commander subfolder.try_resolve_path requiring root_folder in folder_cache
            if (
                not getattr(params, "folder_cache", None)
                or getattr(params, "root_folder", None) is None
            ):
                raise AttributeError("'NoneType' object has no attribute 'subfolders'")
            return json.dumps({"record_uid": kwargs.get("record"), "approvals_required": 1})

    fake_wf_mod = types.ModuleType("keepercommander.commands.workflow.config_commands")
    fake_wf_mod.WorkflowReadCommand = FakeWorkflowRead  # type: ignore[attr-defined]
    monkeypatch.setitem(
        sys.modules, "keepercommander.commands.workflow.config_commands", fake_wf_mod
    )

    manifest_src = {
        "schema": "keeper-workflow.v1",
        "workflows": [{"uid_ref": "wf.db", "name": "DB Gate", "record_uid": "REC_WF"}],
    }
    first = provider.discover_workflows(manifest_src)
    second = provider.discover_workflows(manifest_src)

    assert "REC_WF" in first
    assert "REC_WF" in second
    assert len(sync_calls) == 1

    # Invalidating params resets per-session hydration state for fresh login
    provider._invalidate_keeper_params()
    relogin_params = KeeperParams()
    relogin_params.session_token = "relogin-session-tok"
    provider._keeper_params = relogin_params
    provider.discover_workflows(manifest_src)
    assert len(sync_calls) == 2


def test_live02a_cold_session_nhi_discover_hydrates_enterprise_and_vault(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cold KeeperParams hydrates enterprise and vault before NhiReportCommand.execute."""
    from keepercommander.params import KeeperParams

    provider = _make_cli_provider(monkeypatch)
    cold_params = KeeperParams()
    cold_params.session_token = "live-session-tok"
    assert cold_params.enterprise is None
    provider._keeper_params = cold_params

    enterprise_calls: list[Any] = []
    sync_calls: list[Any] = []

    def fake_query_enterprise(params: Any) -> None:
        enterprise_calls.append(params)
        params.enterprise = {"licenses": [], "nodes": [{"node_id": 1}]}

    def fake_sync_down(params: Any, **kwargs: Any) -> None:
        sync_calls.append(params)
        params.root_folder = SimpleNamespace(uid="ROOT", subfolders=[])
        params.folder_cache = {"ROOT": params.root_folder}

    monkeypatch.setattr("keepercommander.api.query_enterprise", fake_query_enterprise)
    monkeypatch.setattr("keepercommander.api.sync_down", fake_sync_down)

    class FakeNhiReportCommand:
        def execute(self, params: Any, **kwargs: Any) -> str:
            # Exact failure from LIVE-02e: aram.py accesses params.enterprise.get('licenses')
            _ = params.enterprise.get("licenses")
            return json.dumps(
                {
                    "all": [
                        {
                            "identifier": "REC_NHI_1",
                            "type": "PAM User",
                        }
                    ]
                }
            )

    fake_nhi_mod = types.ModuleType("keepercommander.commands.nhi_report")
    fake_nhi_mod.NhiReportCommand = FakeNhiReportCommand  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.nhi_report", fake_nhi_mod)

    manifest_src = {
        "schema": "nhi-agent.v1",
        "resources": [{"uid_ref": "nhi.bot", "record_uid": "REC_NHI_1"}],
    }
    discovered = provider.discover_nhi(manifest_src)
    assert discovered["resources"][0]["record_uid"] == "REC_NHI_1"
    assert len(enterprise_calls) == 1
    assert len(sync_calls) == 1


def test_discover_nhi_zero_matching_report_returns_empty_resources_for_diff(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verified nhi-report with 0 matching items sets resources=[] so compute_nhi_diff plans CREATE."""
    from keeper_manifest.core.domains.ai.models_nhi import NhiAgentManifest
    from keeper_manifest.core.domains.ai.nhi_diff import compute_nhi_diff

    provider = _make_cli_provider(monkeypatch)
    provider._keeper_params = SimpleNamespace(enterprise={"licenses": []})

    class FakeNhiReportCommand:
        def execute(self, params: Any, **kwargs: Any) -> str:
            return json.dumps(
                {
                    "all": [
                        {
                            "identifier": "UNRELATED_LIVE_UID",
                            "type": "KSM Application",
                        }
                    ]
                }
            )

    fake_nhi_mod = types.ModuleType("keepercommander.commands.nhi_report")
    fake_nhi_mod.NhiReportCommand = FakeNhiReportCommand  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.nhi_report", fake_nhi_mod)

    manifest = NhiAgentManifest.model_validate(
        {
            "schema": "nhi-agent.v1",
            "resources": [
                {
                    "uid_ref": "nhi.showcase.ci.deployer",
                    "name": "Showcase CI Deployer",
                    "type": "automation",
                    "purpose": "Pipeline principal promoting signed builds only.",
                    "scope": ["vault:record:rec.showcase.deploy.key"],
                    "allowed_tools": ["github_actions"],
                    "expiration": "2027-12-31",
                    "credential_ref": "keeper-vault:records:rec.showcase.deploy.key",
                }
            ],
        }
    )
    discovered = provider.discover_nhi(manifest)
    assert discovered["resources"] == []
    assert "nhi_report" in discovered

    changes = compute_nhi_diff(manifest, live=discovered)
    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.CREATE
    assert changes[0].uid_ref == "nhi.showcase.ci.deployer"


def test_live02a_offline_fake_params_without_session_token_skips_network_sync(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Offline unit-test stubs without a live session_token must not trigger api.sync_down."""
    provider = _make_cli_provider(monkeypatch)
    fake_params = SimpleNamespace(record_cache={}, subfolder_record_cache={}, enterprise=None)
    provider._keeper_params = fake_params

    monkeypatch.setattr(
        "keepercommander.api.sync_down",
        lambda *_a, **_kw: pytest.fail("offline stub must not call api.sync_down"),
    )
    monkeypatch.setattr(
        "keepercommander.api.query_enterprise",
        lambda *_a, **_kw: pytest.fail("offline stub must not call api.query_enterprise"),
    )

    provider._ensure_vault_synced(fake_params)
    provider._ensure_enterprise_queried(fake_params)


# ---------------------------------------------------------------------------
# 2. LIVE-02 Part B: WorkflowEpmHandler _folder_uid & _run_cmd forwarding
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    (
        "family",
        "discover_method",
        "apply_method",
        "manifest_source",
        "collection_key",
        "resource_type",
        "uid_ref",
        "item_payload",
    ),
    [
        (
            "cspm-remediation.v1",
            "discover_cspm",
            "apply_cspm_plan",
            {
                "schema": "cspm-remediation.v1",
                "name": "cspm-test",
                "policies": [{"uid_ref": "pol.wiz", "name": "Wiz Policy"}],
            },
            "policies",
            "cspm_remediation_policy",
            "pol.wiz",
            {"uid_ref": "pol.wiz", "name": "Wiz Policy"},
        ),
        (
            "mcp-server-allowlist.v1",
            "discover_mcp_allowlist",
            "apply_mcp_allowlist_plan",
            {
                "schema": "mcp-server-allowlist.v1",
                "name": "mcp-test",
                "servers": [{"uid_ref": "srv.keeper", "server_id": "keeper-mcp"}],
            },
            "servers",
            "mcp_server_allowlist",
            "srv.keeper",
            {"uid_ref": "srv.keeper", "server_id": "keeper-mcp"},
        ),
        (
            "agentic-skill-policy.v1",
            "discover_agentic_skill_policy",
            "apply_agentic_skill_policy_plan",
            {
                "schema": "agentic-skill-policy.v1",
                "name": "skill-test",
                "policies": [{"uid_ref": "skill.deploy", "name": "Deploy Prod"}],
            },
            "policies",
            "agentic_skill",
            "skill.deploy",
            {"uid_ref": "skill.deploy", "name": "Deploy Prod"},
        ),
    ],
)
def test_live02b_workflow_epm_handler_forwards_folder_uid_and_run_cmd(
    monkeypatch: pytest.MonkeyPatch,
    family: str,
    discover_method: str,
    apply_method: str,
    manifest_source: dict[str, Any],
    collection_key: str,
    resource_type: str,
    uid_ref: str,
    item_payload: dict[str, Any],
) -> None:
    """CommanderCliProvider forwards _folder_uid, _policy_manifest_name, and _run_cmd for policy artifacts."""
    from keepercommander.params import KeeperParams

    provider = _make_cli_provider(monkeypatch, folder_uid="FOLDER_POLICY_1")
    manifest_name = str(manifest_source["name"])
    provider._policy_manifest_name = manifest_name

    cold_params = KeeperParams()
    cold_params.session_token = "live-policy-tok"
    provider._keeper_params = cold_params

    rm_calls: list[list[str]] = []

    def fake_run_cmd(args: list[str]) -> str:
        rm_calls.append(list(args))
        if len(args) >= 3 and args[0] == "rm":
            uid = args[-1]
            cold_params.record_cache.pop(uid, None)
            for recs in cold_params.subfolder_record_cache.values():
                if isinstance(recs, set):
                    recs.discard(uid)
        return ""

    monkeypatch.setattr(provider, "_run_cmd", fake_run_cmd)

    sync_calls: list[int] = []

    def fake_sync_down(params: Any, **kwargs: Any) -> None:
        sync_calls.append(1)
        params.root_folder = SimpleNamespace(uid="ROOT", subfolders=["FOLDER_POLICY_1"])
        params.folder_cache = {
            "ROOT": params.root_folder,
            "FOLDER_POLICY_1": SimpleNamespace(
                uid="FOLDER_POLICY_1",
                name="Policy Folder",
                parent_uid="",
                type="user_folder",
                subfolders=[],
            ),
        }
        if not hasattr(params, "record_owner_cache"):
            params.record_owner_cache = {}
        params.subfolder_record_cache.setdefault("FOLDER_POLICY_1", set())

    monkeypatch.setattr("keepercommander.api.sync_down", fake_sync_down)

    records_mem: dict[str, Any] = {}

    class FakeTypedRecord:
        def __init__(self) -> None:
            self.record_uid = ""
            self.record_key = b""
            self.title = ""
            self.custom: list[Any] = []

        def load_record_data(self, data: Mapping[str, Any]) -> None:
            self.title = str(data.get("title") or "")

    def fake_persist(params: Any, record: Any, folder: str | None = None) -> None:
        target_folder = folder or "FOLDER_POLICY_1"
        assert target_folder == "FOLDER_POLICY_1"
        records_mem[record.record_uid] = record
        params.subfolder_record_cache.setdefault(target_folder, set()).add(record.record_uid)
        if not hasattr(params, "record_owner_cache"):
            params.record_owner_cache = {}
        params.record_owner_cache[record.record_uid] = SimpleNamespace(owner=True)
        params.record_cache[record.record_uid] = {
            "version": 3,
            "data_unencrypted": json.dumps(
                {"custom": [{"label": f.label, "value": f.value} for f in record.custom]}
            ),
        }

    fake_modules = {
        "keepercommander.vault": SimpleNamespace(
            TypedRecord=FakeTypedRecord,
            KeeperRecord=SimpleNamespace(load=lambda _p, u: records_mem[u]),
            TypedField=SimpleNamespace(
                new_field=lambda t, v, label: SimpleNamespace(type=t, value=[v], label=label)
            ),
        ),
        "keepercommander.record_management": SimpleNamespace(
            add_record_to_folder=fake_persist,
            update_record=fake_persist,
        ),
        "keepercommander.api": SimpleNamespace(sync_down=fake_sync_down),
        "keepercommander.utils": SimpleNamespace(
            generate_uid=lambda: f"UID_{uid_ref}",
            generate_aes_key=lambda: b"0" * 32,
        ),
    }
    monkeypatch.setattr(
        policy_artifacts.importlib,
        "import_module",
        lambda name: fake_modules[name],
    )

    # 1. Cold discover succeeds and returns empty snapshot after hydrating vault
    empty_live = getattr(provider, discover_method)(manifest_source)
    assert len(sync_calls) >= 1
    assert empty_live == {}

    # 2. Dry-run apply succeeds with _folder_uid forwarded
    create_plan = build_plan(
        manifest_name,
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref=uid_ref,
                resource_type=resource_type,
                title=uid_ref,
                after=item_payload,
            )
        ],
        [uid_ref],
    )
    dry_outcomes = getattr(provider, apply_method)(create_plan, dry_run=True)
    assert dry_outcomes[0].details["dry_run"] is True

    # 3. Live CREATE apply + readback discover
    create_outcomes = getattr(provider, apply_method)(create_plan, dry_run=False)
    created_uid = create_outcomes[0].keeper_uid
    assert created_uid == f"UID_{uid_ref}"

    expected_block = "skills" if resource_type == "agentic_skill" else collection_key
    live_after_create = getattr(provider, discover_method)(manifest_source)
    assert len(live_after_create[expected_block]) == 1
    assert live_after_create[expected_block][0]["uid_ref"] == uid_ref

    # 4. Live DELETE apply exercises forwarded _run_cmd(["rm", "--force", ...])
    delete_plan = build_plan(
        manifest_name,
        [
            Change(
                kind=ChangeKind.DELETE,
                uid_ref=uid_ref,
                resource_type=resource_type,
                title=uid_ref,
                keeper_uid=created_uid,
                before=item_payload,
            )
        ],
        [uid_ref],
    )
    setattr(delete_plan, "allow_delete", True)
    del_outcomes = getattr(provider, apply_method)(delete_plan, dry_run=False)
    assert del_outcomes[0].action == "delete"
    assert ["rm", "--force", created_uid] in rm_calls


# ---------------------------------------------------------------------------
# 3. LIVE-04: Automator cold import, enterprise hydration, diagnostics, node=None
# ---------------------------------------------------------------------------


def test_live04_automator_cold_subprocess_import_succeeds() -> None:
    """Fresh Python subprocess resolves Automator commands without circular ImportError."""
    code = (
        "from keeper_manifest.providers._commander_handlers.automator import "
        "_load_automator_command_class\n"
        "for name in ("
        "'AutomatorListCommand', 'AutomatorCreateCommand', "
        "'AutomatorEditCommand', 'AutomatorActionCommand', 'AutomatorDeleteCommand'):\n"
        "    cls = _load_automator_command_class(name)\n"
        "    assert cls is not None, name\n"
        "print('OK')\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    assert proc.stdout.strip() == "OK"


def test_live04_automator_cold_discover_hydrates_enterprise(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cold KeeperParams queries enterprise before AutomatorListCommand accesses params.enterprise."""
    from keepercommander.params import KeeperParams

    cold_params = KeeperParams()
    cold_params.session_token = "auto-cold-tok"
    assert cold_params.enterprise is None

    queried: list[Any] = []

    def fake_query_enterprise(params: Any) -> None:
        queried.append(params)
        params.enterprise = {"nodes": [{"node_id": 100, "data": {}}]}

    monkeypatch.setattr("keepercommander.api.query_enterprise", fake_query_enterprise)

    class FakeAutomatorList:
        def execute(self, params: Any, **kwargs: Any) -> dict[str, Any]:
            # Real AutomatorMixin.ensure_loaded indexes params.enterprise['nodes']
            assert params.enterprise is not None
            _ = params.enterprise["nodes"]
            return {"automators": [{"automatorId": 7, "nodeId": 100, "name": "Edge Auto"}]}

    fake_mod = types.ModuleType("keepercommander.commands.automator")
    fake_mod.AutomatorListCommand = FakeAutomatorList  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.automator", fake_mod)

    handler = AutomatorHandler(
        get_keeper_params=lambda: cold_params,
        with_keeper_session_refresh=lambda fn: fn(),
    )
    rows = handler.discover_automators()
    assert len(queried) == 1
    assert rows[0]["automator_id"] == "7"


def test_live04_automator_import_error_reports_real_cause(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Real ImportError includes the underlying cause instead of claiming missing command."""
    monkeypatch.delitem(sys.modules, "keepercommander.commands.automator", raising=False)

    def broken_import(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "keepercommander.commands.enterprise":
            return types.ModuleType(name)
        if name == "keepercommander.commands.automator":
            raise ImportError("missing cryptography dependency xyz")
        raise ImportError(name)

    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.automator.importlib.import_module",
        broken_import,
    )
    handler = AutomatorHandler(
        get_keeper_params=lambda: object(),
        with_keeper_session_refresh=lambda fn: fn(),
    )
    with pytest.raises(CapabilityError) as exc_info:
        handler.discover_automators()

    assert "missing cryptography dependency xyz" in exc_info.value.reason
    assert "does not expose AutomatorListCommand" not in exc_info.value.reason


def test_live04_automator_create_omits_node_when_none(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """apply_automator_create must not pass node='None' when node_id is None."""
    captured_kwargs: list[dict[str, Any]] = []

    class FakeCreate:
        def execute(self, params: Any, **kwargs: Any) -> dict[str, Any]:
            captured_kwargs.append(dict(kwargs))
            return {"automator_id": "55"}

    class FakeAction:
        def execute(self, params: Any, **kwargs: Any) -> None:
            return None

    fake_mod = types.ModuleType("keepercommander.commands.automator")
    fake_mod.AutomatorCreateCommand = FakeCreate  # type: ignore[attr-defined]
    fake_mod.AutomatorActionCommand = FakeAction  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.automator", fake_mod)

    handler = AutomatorHandler(
        get_keeper_params=lambda: "OFFLINE_PARAMS",
        with_keeper_session_refresh=lambda fn: fn(),
    )
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="auto.root",
        resource_type="automator",
        title="Root Auto",
        after={"name": "Root Auto", "node_id": None, "enabled": False},
    )
    out = handler.apply_automator_create(change, dry_run=False)
    assert out.keeper_uid == "55"
    assert captured_kwargs == [{"name": "Root Auto"}]


# ---------------------------------------------------------------------------
# 4. LIVE-09: MspHandler.with_mc_context error translation & callback safety
# ---------------------------------------------------------------------------


def test_live09_with_mc_context_wraps_command_error_preserving_cause(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CommandError from SwitchToMcCommand wraps into CapabilityError with __cause__."""
    from keepercommander.error import CommandError

    restore_calls: list[str] = []

    class FakeSwitchToMc:
        def execute(self, params: Any, **kwargs: Any) -> None:
            raise CommandError("switch-to-mc", 'Managed Company "999999" not found')

    class FakeSwitchToMsp:
        def execute(self, params: Any, **kwargs: Any) -> None:
            restore_calls.append("restored")

    fake_msp = types.ModuleType("keepercommander.commands.msp")
    fake_msp.current_mc_id = None  # type: ignore[attr-defined]
    fake_msp.mc_params_dict = {}  # type: ignore[attr-defined]
    fake_msp.SwitchToMcCommand = FakeSwitchToMc  # type: ignore[attr-defined]
    fake_msp.SwitchToMspCommand = FakeSwitchToMsp  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.msp", fake_msp)

    provider = _make_cli_provider(monkeypatch)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: object())

    with pytest.raises(CapabilityError) as exc_info:
        provider._with_mc_context("999999", lambda _p: pytest.fail("callback must not run"))

    err = exc_info.value
    assert err.context.get("family") == "msp-environment.v1"
    assert err.context.get("command") == "SwitchToMcCommand"
    assert "999999" in err.reason
    assert isinstance(err.__cause__, CommandError)
    assert restore_calls == []


def test_live09_with_mc_context_wraps_warmup_error_and_preserves_callback_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Warmup errors wrap into CapabilityError, while callback domain errors pass through."""
    from keepercommander.error import CommandError

    provider = _make_cli_provider(monkeypatch)
    warmup_params = SimpleNamespace(enterprise=None)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: warmup_params)

    def failing_warmup(_params: Any) -> None:
        raise CommandError("enterprise", "MSP enterprise load failed")

    monkeypatch.setattr("keepercommander.api.query_enterprise", failing_warmup)

    class OkSwitchToMc:
        def execute(self, params: Any, **kwargs: Any) -> None:
            import keepercommander.commands.msp as _m

            _m.current_mc_id = 42
            _m.mc_params_dict = {42: SimpleNamespace(enterprise={})}

    restore_calls: list[str] = []

    class OkSwitchToMsp:
        def execute(self, params: Any, **kwargs: Any) -> None:
            import keepercommander.commands.msp as _m

            restore_calls.append("restored")
            _m.current_mc_id = None

    fake_msp = types.ModuleType("keepercommander.commands.msp")
    fake_msp.current_mc_id = None  # type: ignore[attr-defined]
    fake_msp.mc_params_dict = {}  # type: ignore[attr-defined]
    fake_msp.SwitchToMcCommand = OkSwitchToMc  # type: ignore[attr-defined]
    fake_msp.SwitchToMspCommand = OkSwitchToMsp  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.msp", fake_msp)

    with pytest.raises(CapabilityError) as warmup_exc:
        provider._with_mc_context("42", lambda _p: "ok")
    assert isinstance(warmup_exc.value.__cause__, CommandError)
    assert warmup_exc.value.context.get("command") == "SwitchToMcCommand"

    # Now let warmup succeed and verify inner callback ValueError is NOT wrapped in CapabilityError
    monkeypatch.setattr(
        "keepercommander.api.query_enterprise",
        lambda p: setattr(p, "enterprise", {"managed_companies": []}),
    )

    class DomainCallbackError(ValueError):
        pass

    with pytest.raises(DomainCallbackError, match="domain-specific"):
        provider._with_mc_context(
            "42", lambda _mc_params: (_ for _ in ()).throw(DomainCallbackError("domain-specific"))
        )
    assert restore_calls == ["restored"]


# ---------------------------------------------------------------------------
# 5. COR-01: JIT planning live state fails closed on commander/service
# ---------------------------------------------------------------------------


def test_cor01_jit_planning_refuses_commander_and_service_keeps_mock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """jit-access.v1 refuses native planning without verified readback; MockProvider works."""
    manifest = JitManifestV1.model_validate(
        {
            "schema": "jit-access.v1",
            "name": "jit-prod",
            "policies": [
                {
                    "name": "prod-db-jit",
                    "principal": "alice@example.com",
                    "resources": [{"uid_ref": "res.db1", "role": "admin"}],
                }
            ],
        }
    )

    # Backward-compatible helper symbols remain importable
    assert callable(_jit_apply_order)
    assert callable(_jit_binding_payload)

    cli_provider = _make_cli_provider(monkeypatch)
    svc_provider = CommanderServiceProvider(api_key="test-key", folder_uid="FOLDER_1")

    # 1. _build_jit_policy_changes refuses CommanderCliProvider & CommanderServiceProvider
    with pytest.raises(CapabilityError, match="jit-access"):
        _build_jit_policy_changes(manifest, cli_provider)

    with pytest.raises(CapabilityError, match="jit-access"):
        _build_jit_policy_changes(manifest, svc_provider)

    # 2. discover_family_states fails closed on commander & service
    slots = SimpleNamespace(jit=manifest)
    with pytest.raises(CapabilityError):
        discover_family_states(
            cli_provider, slots, provider_name="commander", manifest_name="jit-prod"
        )
    with pytest.raises(CapabilityError):
        discover_family_states(
            svc_provider, slots, provider_name="service", manifest_name="jit-prod"
        )

    # 3. MockProvider plans CREATE -> applies -> re-plans NOOP cleanly
    mock_provider = MockProvider("jit-prod")
    first_changes = _build_jit_policy_changes(manifest, mock_provider)
    assert len(first_changes) == 1
    assert first_changes[0].kind is ChangeKind.CREATE

    plan = build_plan("jit-prod", first_changes, _jit_apply_order(manifest))
    mock_provider.apply_jit_access_plan(plan, dry_run=False)

    second_changes = _build_jit_policy_changes(manifest, mock_provider)
    assert len(second_changes) == 1
    assert second_changes[0].kind is ChangeKind.NOOP


# ---------------------------------------------------------------------------
# 6. COR-08: Legacy KSM shared-folder reference canonicalization
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("desired_ref", "live_ref"),
    [
        ("keeper-vault:shared-folders:SF_OPS_1", "keeper-vault:shared_folders:SF_OPS_1"),
        ("keeper-vault:shared_folders:SF_OPS_1", "keeper-vault:shared-folders:SF_OPS_1"),
        ("keeper-vault:shared-folders:SF_OPS_1", "keeper-vault:shared-folders:SF_OPS_1"),
    ],
)
def test_cor08_ksm_diff_canonicalizes_hyphen_and_underscore_shared_folder_refs(
    desired_ref: str,
    live_ref: str,
) -> None:
    """Equivalent shared-folder refs (hyphen vs underscore) produce NOOP, not CREATE+DELETE."""
    manifest = KsmManifestV1.model_validate(
        {
            "schema": "keeper-ksm.v1",
            "apps": [{"uid_ref": "app.api", "name": "API App"}],
            "record_shares": [
                {
                    "app_uid_ref": "keeper-ksm:apps:app.api",
                    "shared_folder_uid_ref": desired_ref,
                    "editable": False,
                }
            ],
        }
    )
    live = {
        "apps": [{"uid_ref": "app.api", "name": "API App", "keeper_uid": "APP_UID"}],
        "record_shares": [
            {
                "app_uid_ref": "keeper-ksm:apps:app.api",
                "shared_folder_uid_ref": live_ref,
                "editable": False,
                "keeper_uid": "APP_UID|SF_OPS_1",
            }
        ],
    }

    changes = compute_ksm_diff(manifest, live, allow_delete=True)
    share_changes = [c for c in changes if c.resource_type == "ksm_record_share"]
    assert len(share_changes) == 1
    assert share_changes[0].kind is ChangeKind.NOOP


# ---------------------------------------------------------------------------
# 7. COR-14: SIEM controls preflight refusal & supported mappings
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("description", "change"),
    [
        (
            "webhook sink custom token",
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="sink.wh",
                resource_type="siem_sink",
                title="wh",
                after={
                    "uid_ref": "sink.wh",
                    "name": "wh",
                    "type": "webhook",
                    "endpoint": "https://siem.example.com/hec",
                    "token": "keeper-vault:records:REC_TOK",
                    "batch_size": 500,
                    "flush_interval_sec": 30,
                },
            ),
        ),
        (
            "webhook sink severity_min filter",
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="sink.sev",
                resource_type="siem_sink",
                title="sev",
                after={
                    "uid_ref": "sink.sev",
                    "name": "sev",
                    "type": "webhook",
                    "endpoint": "https://siem.example.com/hec",
                    "filter": {"event_types": ["login_failed"], "severity_min": "high"},
                    "batch_size": 500,
                    "flush_interval_sec": 30,
                },
            ),
        ),
        (
            "webhook sink non-default batch_size",
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="sink.batch",
                resource_type="siem_sink",
                title="batch",
                after={
                    "uid_ref": "sink.batch",
                    "name": "batch",
                    "type": "webhook",
                    "endpoint": "https://siem.example.com/hec",
                    "batch_size": 100,
                    "flush_interval_sec": 30,
                },
            ),
        ),
        (
            "webhook sink flush_interval_seconds",
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="sink.flush",
                resource_type="siem_sink",
                title="flush",
                after={
                    "uid_ref": "sink.flush",
                    "name": "flush",
                    "type": "webhook",
                    "endpoint": "https://siem.example.com/hec",
                    "flush_interval_seconds": 10,
                },
            ),
        ),
        (
            "alert exclude_events",
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="alert.excl",
                resource_type="siem_alert",
                title="excl",
                after={
                    "uid_ref": "alert.excl",
                    "name": "excl",
                    "exclude_events": ["logout"],
                },
            ),
        ),
        (
            "alert tls_verify=False",
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="alert.tls",
                resource_type="siem_alert",
                title="tls",
                after={
                    "uid_ref": "alert.tls",
                    "name": "tls",
                    "tls_verify": False,
                    "recipients": [{"type": "webhook", "endpoint": "https://siem.example.com/h"}],
                },
            ),
        ),
        (
            "alert recipient auth_header",
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="alert.hdr",
                resource_type="siem_alert",
                title="hdr",
                after={
                    "uid_ref": "alert.hdr",
                    "name": "hdr",
                    "recipients": [
                        {
                            "type": "webhook",
                            "endpoint": "https://siem.example.com/h",
                            "auth_header": "Bearer custom",
                        }
                    ],
                },
            ),
        ),
        (
            "alert invalid frequency unit",
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="alert.freq",
                resource_type="siem_alert",
                title="freq",
                after={
                    "uid_ref": "alert.freq",
                    "name": "freq",
                    "frequency": "10:seconds",
                },
            ),
        ),
    ],
)
def test_cor14_siem_preflight_refuses_unsupported_controls_before_any_writes(
    monkeypatch: pytest.MonkeyPatch,
    description: str,
    change: Change,
) -> None:
    """Unsupported SIEM controls fail closed BEFORE executing any preceding alert write."""
    provider = _make_cli_provider(monkeypatch)
    monkeypatch.setattr(
        provider,
        "_get_keeper_params",
        lambda: SimpleNamespace(enterprise={"users": []}),
    )

    valid_first_change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="alert.valid_first",
        resource_type="siem_alert",
        title="valid-first",
        after={"uid_ref": "alert.valid_first", "name": "valid-first", "frequency": "1:event"},
    )
    plan = Plan(
        manifest_name=SIEM_FAMILY,
        changes=[valid_first_change, change],
        order=["alert.valid_first", change.uid_ref or "second"],
    )

    write_calls: list[str] = []

    class FailIfWritten:
        def execute(self, params: Any, **kwargs: Any) -> Any:
            write_calls.append(str(kwargs))
            return "[]"

    fake_mod = MagicMock(
        AuditAlertList=FailIfWritten,
        AuditAlertAdd=FailIfWritten,
        AuditAlertEdit=FailIfWritten,
        AuditAlertDelete=FailIfWritten,
        AuditAlertRecipients=FailIfWritten,
    )
    with patch("importlib.import_module", return_value=fake_mod):
        with pytest.raises(CapabilityError) as exc_info:
            provider.apply_siem_plan(plan, dry_run=False)

    assert write_calls == [], f"{description}: executed Commander calls before preflight failed!"
    assert exc_info.value.reason


def test_cor14_siem_maps_supported_frequency_and_include_events(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Supported frequency ('2:hours' -> '2:hour') and include_events map to Commander kwargs."""
    provider = _make_cli_provider(monkeypatch)
    monkeypatch.setattr(
        provider,
        "_get_keeper_params",
        lambda: SimpleNamespace(enterprise={"users": []}),
    )

    sink_change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="sink.wh_ok",
        resource_type="siem_sink",
        title="wh-ok",
        after={
            "uid_ref": "sink.wh_ok",
            "name": "wh-ok",
            "type": "webhook",
            "endpoint": "https://siem.example.com/hook",
            "frequency": "2:hours",
            "include_events": ["login_failed", "role_change"],
        },
    )
    plan = Plan(manifest_name=SIEM_FAMILY, changes=[sink_change], order=["sink.wh_ok"])

    add_calls: list[dict[str, Any]] = []

    class FakeList:
        def execute(self, params: Any, **kwargs: Any) -> str:
            return '[{"id": 42, "name": "wh-ok"}]' if add_calls else "[]"

    class FakeAdd:
        def execute(self, params: Any, **kwargs: Any) -> None:
            add_calls.append(dict(kwargs))

    fake_mod = MagicMock(
        AuditAlertList=FakeList,
        AuditAlertAdd=FakeAdd,
        AuditAlertRecipients=MagicMock(),
    )
    with patch("importlib.import_module", return_value=fake_mod):
        outcomes = provider.apply_siem_plan(plan, dry_run=False)

    assert len(add_calls) == 1
    assert add_calls[0]["frequency"] == "2:hour"
    assert add_calls[0]["audit_event"] == ["login_failed", "role_change"]
    assert outcomes[0].action == "created"
    assert outcomes[0].keeper_uid == "42"
    assert fake_mod.AuditAlertRecipients.return_value.execute.call_args.kwargs["target"] == "42"


# ---------------------------------------------------------------------------
# 8. COR-02: VaultHandler folder deletion emptiness verification
# ---------------------------------------------------------------------------


def test_cor02_vault_shared_folders_manifest_guard_intact(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Phase 7 manifest_source['shared_folders'] guard remains intact."""
    provider = _make_cli_provider(monkeypatch)
    provider._manifest_source = {"shared_folders": [{"uid_ref": "sf.1", "title": "Ops"}]}
    plan = Plan("vault", [], [])
    with pytest.raises(CapabilityError, match="Phase 7"):
        provider._apply_vault_plan(plan, dry_run=False)


def test_cor02_vault_delete_folder_refuses_non_empty_or_unverifiable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Forced folder deletion refuses non-empty records, child subfolders, or missing state."""
    provider = _make_cli_provider(monkeypatch)
    cmd_calls: list[list[str]] = []
    monkeypatch.setattr(provider, "_run_cmd", lambda args: cmd_calls.append(list(args)) or "")

    # Case 1: Live folder state cannot be verified (unauthenticated / missing folder_cache)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: SimpleNamespace())
    with pytest.raises(CapabilityError, match="empty|verify|folder"):
        provider._delete_folder(path_or_uid="SF_TARGET")
    assert cmd_calls == []

    # Case 2: Target folder contains records
    params_with_records = SimpleNamespace(
        folder_cache={"SF_TARGET": SimpleNamespace(uid="SF_TARGET", subfolders=[])},
        shared_folder_cache={"SF_TARGET": {"records": [{"record_uid": "REC_1"}]}},
        subfolder_record_cache={"SF_TARGET": {"REC_1"}},
        record_cache={"REC_1": {"version": 3}},
    )
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params_with_records)
    del_plan = Plan(
        "vault",
        [
            Change(
                kind=ChangeKind.DELETE,
                uid_ref="sf.non_empty",
                resource_type=_VAULT_SHARED_FOLDER_RESOURCE_TYPE,
                title="Non Empty",
                keeper_uid="SF_TARGET",
                before={"title": "Non Empty"},
            )
        ],
        ["sf.non_empty"],
    )
    setattr(del_plan, "allow_delete", True)

    with pytest.raises(CapabilityError, match="record|non-empty|empty"):
        provider._apply_vault_plan(del_plan, dry_run=False)
    assert cmd_calls == []

    # Case 3: Target folder contains child subfolders
    params_with_subfolders = SimpleNamespace(
        folder_cache={
            "SF_TARGET": SimpleNamespace(uid="SF_TARGET", subfolders=["CHILD_UF"]),
            "CHILD_UF": SimpleNamespace(uid="CHILD_UF", parent_uid="SF_TARGET", subfolders=[]),
        },
        shared_folder_cache={"SF_TARGET": {"records": []}},
        subfolder_record_cache={"SF_TARGET": set()},
        record_cache={},
    )
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params_with_subfolders)
    with pytest.raises(CapabilityError, match="subfolder|non-empty|empty"):
        provider._apply_vault_plan(del_plan, dry_run=False)
    assert cmd_calls == []

    # Case 4: Verified empty owned shared folder succeeds and runs rmdir -f
    from base64 import urlsafe_b64encode

    from keeper_manifest.providers import _commander_cli_helpers

    acct_bytes = b"cor02-owner-acct"
    acct_uid = urlsafe_b64encode(acct_bytes).rstrip(b"=").decode()
    params_empty = SimpleNamespace(
        account_uid_bytes=acct_bytes,
        root_folder=SimpleNamespace(type="/", uid=None, subfolders=["SF_TARGET"]),
        folder_cache={
            "SF_TARGET": SimpleNamespace(
                uid="SF_TARGET",
                type="shared_folder",
                parent_uid=None,
                subfolders=[],
            )
        },
        shared_folder_cache={"SF_TARGET": {"shared_folder_uid": "SF_TARGET", "records": []}},
        subfolder_record_cache={"SF_TARGET": set()},
        record_cache={},
    )
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params_empty)
    monkeypatch.setattr(
        _commander_cli_helpers,
        "_pam_shared_folder_owner_uids",
        lambda _params: {"SF_TARGET": acct_uid},
    )
    outcomes = provider._apply_vault_plan(del_plan, dry_run=False)
    assert cmd_calls == [["rmdir", "-f", "SF_TARGET"]]
    assert outcomes[0].action == "delete"
    assert outcomes[0].details["removed"] is True


# ---------------------------------------------------------------------------
# 9. KM-12: ContextIdentity & SessionReadiness Contracts + Provider Hydration
# ---------------------------------------------------------------------------


def test_km12_context_identity_and_session_readiness_core_contracts() -> None:
    """KM-12: ContextIdentity & SessionReadiness exist in core.interfaces and enforce independent planes."""
    import keeper_manifest.core as core_pkg
    import keeper_manifest.core.interfaces as interfaces_mod

    ContextIdentity = getattr(interfaces_mod, "ContextIdentity", None)
    SessionReadiness = getattr(interfaces_mod, "SessionReadiness", None)
    assert ContextIdentity is not None, "ContextIdentity missing from core.interfaces"
    assert SessionReadiness is not None, "SessionReadiness missing from core.interfaces"
    assert getattr(core_pkg, "ContextIdentity", None) is ContextIdentity
    assert getattr(core_pkg, "SessionReadiness", None) is SessionReadiness

    base = ContextIdentity(
        principal="alice@example.com",
        tenant_id="1001",
        target_mc="",
        folder_uid="FOLDER_A",
        provider="commander:1",
        sdk_identity="18.1.9",
        session_generation=1,
    )
    readiness = SessionReadiness(context=base)
    readiness.mark_authenticated(now_monotonic=10.0)
    assert readiness.authenticated is True
    assert readiness.vault_ready is False
    assert readiness.enterprise_ready is False
    assert not readiness.is_vault_fresh(base, now_monotonic=10.0, ttl_seconds=30.0)
    assert not readiness.is_enterprise_fresh(base, now_monotonic=10.0, ttl_seconds=30.0)

    # Vault ready does NOT make enterprise ready, and vice versa.
    readiness.mark_vault_ready(now_monotonic=12.0)
    assert readiness.is_vault_fresh(base, now_monotonic=20.0, ttl_seconds=30.0)
    assert not readiness.is_enterprise_fresh(base, now_monotonic=20.0, ttl_seconds=30.0)
    assert not readiness.is_vault_fresh(base, now_monotonic=45.0, ttl_seconds=30.0)

    readiness.invalidate_vault()
    readiness.mark_enterprise_ready(now_monotonic=25.0)
    assert not readiness.is_vault_fresh(base, now_monotonic=26.0, ttl_seconds=30.0)
    assert readiness.is_enterprise_fresh(base, now_monotonic=26.0, ttl_seconds=30.0)


def test_km12_invalidated_nonnone_enterprise_and_all_seven_identity_dimensions_force_refresh(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """KM-12: Pre-populated params.enterprise + invalidation, TTL expiry, failed refresh, and each of 7 dimensions force query_enterprise."""
    from keeper_manifest.providers._commander_mixins import _shared as shared_mod

    clock = [50.0]
    monkeypatch.setattr(shared_mod.time, "monotonic", lambda: clock[0])

    query_calls: list[tuple[str, str]] = []
    fail_next = [False]

    def fake_query_enterprise(target: Any) -> None:
        if fail_next[0]:
            raise RuntimeError("transient enterprise RPC failure")
        query_calls.append(
            (str(getattr(target, "user", "")), str(getattr(target, "enterprise_id", "")))
        )
        target.enterprise = {"seq": len(query_calls), "nodes": []}

    sync_calls: list[int] = []

    def fake_sync_down(target: Any, **_kwargs: Any) -> None:
        sync_calls.append(1)
        target.root_folder = SimpleNamespace(uid="ROOT", subfolders=[])
        target.folder_cache = {"ROOT": target.root_folder}

    monkeypatch.setattr("keepercommander.api.query_enterprise", fake_query_enterprise)
    monkeypatch.setattr("keepercommander.api.sync_down", fake_sync_down)

    provider = _make_cli_provider(monkeypatch, folder_uid="FOLDER_1")
    params = SimpleNamespace(
        session_token="tok-gen-1",
        user="alice@example.com",
        enterprise_id="ENT_1",
        enterprise={"stale_prepopulated": True},
        root_folder=SimpleNamespace(uid="OLD_ROOT", subfolders=[]),
        folder_cache={"OLD_ROOT": SimpleNamespace(uid="OLD_ROOT", subfolders=[])},
        record_cache={},
    )
    provider._keeper_params = params

    # 1. Explicit invalidation while params.enterprise is non-None MUST call query_enterprise!
    shared_mod._invalidate_enterprise_session_cache(params)
    assert params.enterprise == {"stale_prepopulated": True}
    assert provider._ensure_enterprise_queried(params, ttl_seconds=30.0) is True
    assert len(query_calls) == 1
    assert sync_calls == [], "Enterprise refresh must not trigger vault sync_down"

    # Also verify _hydrate_enterprise_session (even with ttl_seconds=None) honors invalidation on non-None dict!
    shared_mod._invalidate_enterprise_session_cache(params)
    shared_mod._hydrate_enterprise_session(params, ttl_seconds=None)
    assert len(query_calls) == 2

    # 2. Same ContextIdentity within TTL reuses without querying again; clock past TTL forces refresh.
    assert provider._ensure_enterprise_queried(params, ttl_seconds=30.0) is False
    assert len(query_calls) == 2
    clock[0] += 31.0
    assert provider._ensure_enterprise_queried(params, ttl_seconds=30.0) is True
    assert len(query_calls) == 3

    # 3. Failed refresh after invalidation must NOT stamp fresh readiness; subsequent retry succeeds cleanly!
    shared_mod._invalidate_enterprise_session_cache(params)
    fail_next[0] = True
    with pytest.raises(RuntimeError, match="transient enterprise RPC failure"):
        provider._ensure_enterprise_queried(params, ttl_seconds=30.0)
    fail_next[0] = False
    assert provider._ensure_enterprise_queried(params, ttl_seconds=30.0) is True
    assert len(query_calls) == 4

    # 4. Vary each of the 7 ContextIdentity dimensions on the SAME reused params/provider!
    # (a) principal
    params.user = "bob@example.com"
    assert provider._ensure_enterprise_queried(params, ttl_seconds=30.0) is True
    assert len(query_calls) == 5

    # (b) tenant_id
    params.enterprise_id = "ENT_2"
    assert provider._ensure_enterprise_queried(params, ttl_seconds=30.0) is True
    assert len(query_calls) == 6

    # (c) target_mc
    params.mc_enterprise_id = "MC_77"
    assert provider._ensure_enterprise_queried(params, ttl_seconds=30.0) is True
    assert len(query_calls) == 7

    # (d) folder_uid
    provider._folder_uid = "FOLDER_2"
    assert provider._ensure_enterprise_queried(params, ttl_seconds=30.0) is True
    assert len(query_calls) == 8

    # (e) provider (second provider instance sharing same params)
    provider_two = _make_cli_provider(monkeypatch, folder_uid="FOLDER_2")
    assert provider_two._ensure_enterprise_queried(params, ttl_seconds=30.0) is True
    assert len(query_calls) == 9

    # (f) sdk_identity
    params._km_sdk_identity = "18.2.0-custom"
    assert provider_two._ensure_enterprise_queried(params, ttl_seconds=30.0) is True
    assert len(query_calls) == 10

    # (g) session_generation (both _invalidate_keeper_params and session_token rotation)
    provider_two._keeper_params = params
    provider_two._invalidate_keeper_params()
    provider_two._keeper_params = params
    assert provider_two._ensure_enterprise_queried(params, ttl_seconds=30.0) is True
    assert len(query_calls) == 11

    params.session_token = "tok-gen-2"
    assert provider_two._ensure_enterprise_queried(params, ttl_seconds=30.0) is True
    assert len(query_calls) == 12

    # 5. Vault readiness remains independent and bare object() / __new__ provider never crash on setattr.
    shared_mod._invalidate_sync_down_cache(params)
    assert provider_two._ensure_vault_synced(params, ttl_seconds=30.0) is True
    assert len(sync_calls) == 1

    bare_provider = CommanderCliProvider.__new__(CommanderCliProvider)
    bare_obj = object()
    assert bare_provider._ensure_vault_synced(bare_obj) is False
    assert bare_provider._ensure_enterprise_queried(bare_obj) is False
    shared_mod._invalidate_enterprise_session_cache(bare_obj)
    shared_mod._invalidate_sync_down_cache(bare_obj)


def test_km12_r2_real_commander_swallowed_qe_failure_and_failed_forced_refresh_invalidation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """KM12-CONTEXT-02 & KM12-CONTEXT-03: Swallowed real api.query_enterprise failure never stamps enterprise_ready, and failed forced refresh clears prior plane readiness."""
    import keepercommander.api as real_api
    from keepercommander.params import KeeperParams

    from keeper_manifest.providers._commander_mixins import _shared as shared_mod

    monkeypatch.setattr(shared_mod.time, "monotonic", lambda: 500.0)

    # 1. KM12-CONTEXT-02: Real pinned keepercommander.api.query_enterprise catches qe() exceptions and leaves params.enterprise = None.
    qe_attempts: list[int] = []

    def failing_qe(_params: Any, **_kw: Any) -> None:
        qe_attempts.append(1)
        raise RuntimeError("synthetic-qe-rpc-failure")

    monkeypatch.setattr(real_api, "qe", failing_qe)
    provider = _make_cli_provider(monkeypatch, folder_uid="FOLDER_QE")
    params_qe = KeeperParams()
    params_qe.session_token = "tok-qe-1"
    params_qe.user = "qe@example.com"
    params_qe.enterprise_id = "ENT_QE"
    params_qe.enterprise = None
    provider._keeper_params = params_qe

    first_res = provider._ensure_enterprise_queried(params_qe, ttl_seconds=60.0)
    second_res = provider._ensure_enterprise_queried(params_qe, ttl_seconds=60.0)
    state_qe = shared_mod._get_session_tracking(params_qe)
    assert params_qe.enterprise is None
    assert first_res is False
    assert second_res is False
    assert len(qe_attempts) == 2, "Second call must retry when swallowed qe() left enterprise=None"
    assert state_qe is not None
    assert not any(e.enterprise_ready for e in state_qe.readiness_by_context.values())

    # 2. KM12-CONTEXT-03: Failed forced refresh on all 4 entrypoints invalidates prior fresh readiness of THAT plane only!
    for entry_kind in ("method_enterprise", "helper_enterprise", "method_vault", "helper_vault"):
        p = SimpleNamespace(
            session_token=f"tok-{entry_kind}",
            user="refresh@example.com",
            enterprise_id="ENT_R",
            enterprise=None,
            record_cache={},
            folder_cache={},
            root_folder=None,
        )
        prov = _make_cli_provider(monkeypatch, folder_uid="FOLDER_R")
        prov._keeper_params = p
        attempts: list[int] = []
        should_fail = [False]

        def stub_qe(target: Any, _att=attempts, _fail=should_fail, **_kw: Any) -> None:
            _att.append(1)
            if _fail[0]:
                raise RuntimeError("synthetic-forced-refresh-failure")
            target.enterprise = {"nodes": [], "seq": len(_att)}

        def stub_sync(target: Any, _att=attempts, _fail=should_fail, **_kw: Any) -> None:
            _att.append(1)
            if _fail[0]:
                raise RuntimeError("synthetic-forced-refresh-failure")
            target.root_folder = SimpleNamespace(uid="R", subfolders=[])
            target.folder_cache = {"R": target.root_folder}
            target.record_cache = {"ok": len(_att)}

        monkeypatch.setattr("keepercommander.api.query_enterprise", stub_qe)
        monkeypatch.setattr("keepercommander.api.sync_down", stub_sync)

        is_ent = "enterprise" in entry_kind
        # Seed the opposite plane first to verify plane independence during failure!
        if is_ent:
            assert prov._ensure_vault_synced(p, ttl_seconds=60.0) is True
            attempts.clear()
        else:
            assert prov._ensure_enterprise_queried(p, ttl_seconds=60.0) is True
            attempts.clear()

        def _invoke(
            force: bool = False, _ek: str = entry_kind, _prov: Any = prov, _p: Any = p
        ) -> None:
            if _ek == "method_enterprise":
                _prov._ensure_enterprise_queried(_p, force=force, ttl_seconds=60.0)
            elif _ek == "helper_enterprise":
                shared_mod._hydrate_enterprise_session(
                    _p,
                    force=force,
                    ttl_seconds=60.0,
                    context=shared_mod._build_context_identity_for_params(_p, provider=_prov),
                )
            elif _ek == "method_vault":
                _prov._ensure_vault_synced(_p, force=force, ttl_seconds=60.0)
            else:
                shared_mod._coalesced_sync_down(
                    _p,
                    force=force,
                    ttl_seconds=60.0,
                    context=shared_mod._build_context_identity_for_params(_p, provider=_prov),
                )

        # Warm plane -> force refresh fails -> ordinary call MUST retry (3 total attempts) and prior readiness must be False!
        _invoke(force=False)
        assert len(attempts) == 1
        should_fail[0] = True
        with pytest.raises(RuntimeError, match="synthetic-forced-refresh-failure"):
            _invoke(force=True)
        st = shared_mod._get_session_tracking(p)
        assert st is not None
        plane_ready = any(
            (e.enterprise_ready if is_ent else e.vault_ready)
            for e in st.readiness_by_context.values()
        )
        other_ready = any(
            (e.vault_ready if is_ent else e.enterprise_ready)
            for e in st.readiness_by_context.values()
        )
        assert not plane_ready, f"{entry_kind} kept stale readiness after failed forced refresh"
        assert other_ready, f"{entry_kind} clobbered opposite plane readiness"

        with pytest.raises(RuntimeError, match="synthetic-forced-refresh-failure"):
            _invoke(force=False)
        assert len(attempts) == 3, f"{entry_kind} skipped retry after failed forced refresh"


# ---------------------------------------------------------------------------
# Slice 3D (KM-21 / KM-22): 50-record discover() sync_down dedup & share batching
# ---------------------------------------------------------------------------


def _build_synthetic_vault_harness(
    record_count: int,
    *,
    title_prefix: str = "Synth50",
    folder_bytes: bytes = b"LIVE50_FOLDER_01",
) -> dict[str, Any]:
    """Construct encrypted protobuf vault fixtures for real SDK sync_down + ls + get."""
    import hashlib

    from keepercommander import crypto, utils
    from keepercommander.params import KeeperParams
    from keepercommander.proto import SyncDown_pb2, record_pb2

    data_key = b"\x21" * 32
    folder_key = b"\x42" * 32
    folder_uid = utils.base64_url_encode(folder_bytes)
    expected_uids: list[str] = []

    def build_full_response(prefix: str) -> SyncDown_pb2.SyncDownResponse:
        resp = SyncDown_pb2.SyncDownResponse()
        resp.cacheStatus = SyncDown_pb2.CLEAR
        resp.continuationToken = f"cont-{prefix}".encode()

        uf = resp.userFolders.add()
        uf.folderUid = folder_bytes
        uf.userFolderKey = crypto.encrypt_aes_v1(folder_key, data_key)
        uf.keyType = record_pb2.ENCRYPTED_BY_DATA_KEY
        uf.revision = 1
        uf.data = crypto.encrypt_aes_v1(b'{"name": "LiveRemediationFolder"}', folder_key)

        uids_local: list[str] = []
        for idx in range(record_count):
            uid_bytes = f"L50_REC_{idx:08d}".encode("ascii")
            uid_str = utils.base64_url_encode(uid_bytes)
            uids_local.append(uid_str)
            rec_key = hashlib.sha256(uid_bytes).digest()

            rmd = resp.recordMetaData.add()
            rmd.recordUid = uid_bytes
            rmd.owner = True
            rmd.canEdit = True
            rmd.canShare = True
            rmd.recordKey = crypto.encrypt_aes_v2(rec_key, data_key)
            rmd.recordKeyType = record_pb2.ENCRYPTED_BY_DATA_KEY_GCM

            payload_doc = {
                "type": "login",
                "title": f"{prefix} Record {idx:04d}",
                "fields": [
                    {"type": "login", "value": [f"svc-{idx:04d}@acme.example"]},
                    {"type": "url", "value": [f"https://svc-{idx:04d}.acme.example"]},
                ],
                "custom": [
                    {
                        "type": "text",
                        "label": "keeper_declarative_manager",
                        "value": [
                            json.dumps(
                                {
                                    "manifest": "km22-remediation",
                                    "uid_ref": f"login.{idx:04d}",
                                }
                            )
                        ],
                    }
                ],
            }
            rec = resp.records.add()
            rec.recordUid = uid_bytes
            rec.revision = 100 + idx
            rec.version = 3
            rec.shared = True
            rec.clientModifiedTime = 1700000000000 + idx * 1000
            rec.data = crypto.encrypt_aes_v2(
                json.dumps(payload_doc, separators=(",", ":")).encode("utf-8"),
                rec_key,
            )

            ufr = resp.userFolderRecords.add()
            ufr.folderUid = folder_bytes
            ufr.recordUid = uid_bytes

        if not expected_uids:
            expected_uids.extend(uids_local)
        return resp

    inc_resp = SyncDown_pb2.SyncDownResponse()
    inc_resp.cacheStatus = SyncDown_pb2.KEEP
    inc_resp.continuationToken = b"cont-inc"

    def make_params(user: str = "admin@acme.example") -> Any:
        p: Any = KeeperParams()
        p.batch_mode = True
        p.user = user
        p.enterprise_id = "ENT_LIVE50"
        p.session_token = utils.base64_url_encode(b"LIVE50_SESS_TOK1")
        p.data_key = data_key
        p.account_uid_bytes = b"LIVE50_ACCT_0001"
        p.forbid_rsa = True
        return p

    return {
        "folder_uid": folder_uid,
        "expected_uids": expected_uids,
        "full_response": build_full_response(title_prefix),
        "build_full_response": build_full_response,
        "inc_response": inc_resp,
        "make_params": make_params,
    }


def test_km22_discover_50_records_executes_single_sync_down_and_single_batched_share_rpc(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """50-record in-process discover() runs 1 sync_down and 1 batched share RPC with identical output."""
    from keepercommander import api, utils

    from keeper_manifest.providers._commander import transport_helpers

    harness = _build_synthetic_vault_harness(50, title_prefix="Batch50")
    folder_uid = harness["folder_uid"]
    expected_uids = set(harness["expected_uids"])
    full_raw = harness["full_response"].SerializeToString()
    inc_raw = harness["inc_response"].SerializeToString()

    real_sync_down = api.sync_down
    real_load_teams = api.load_available_teams
    real_get_shares = api.get_record_shares

    sync_calls = [0]
    load_teams_calls = [0]
    effective_share_fetches: list[list[str]] = []
    share_rpc_batches: list[list[str]] = []

    def fake_rest(
        _params: Any,
        request: Any,
        endpoint: str,
        *,
        rs_type: Any = None,
        **_kw: Any,
    ) -> Any:
        if endpoint == "vault/sync_down":
            has_tok = bool(getattr(request, "continuationToken", b""))
            out = rs_type()
            out.ParseFromString(inc_raw if has_tok else full_raw)
            return out
        if endpoint in ("vault/get_record_types", "vault/get_change_key_types"):
            return rs_type()
        if endpoint == "vault/get_records_details":
            batch_uids = [utils.base64_url_encode(b) for b in request.recordUid]
            share_rpc_batches.append(batch_uids)
            out = rs_type()
            for uid_b in request.recordUid:
                info = out.recordDataWithAccessInfo.add()
                info.recordUid = uid_b
                up = info.userPermission.add()
                up.username = "admin@acme.example"
                up.owner = True
                up.shareAdmin = True
                up.sharable = True
                up.editable = True
            return out
        raise AssertionError(f"Unexpected REST endpoint: {endpoint}")

    def fake_communicate(_params: Any, request: dict[str, Any], **_kw: Any) -> dict[str, Any]:
        if request.get("command") == "get_available_teams":
            return {
                "result": "success",
                "teams": [
                    {
                        "team_uid": utils.base64_url_encode(b"TEAM_SYNTH_50_01"),
                        "team_name": "Platform Security",
                    }
                ],
            }
        raise AssertionError(f"Unexpected JSON command: {request!r}")

    def spy_sync(params: Any, *args: Any, **kwargs: Any) -> Any:
        sync_calls[0] += 1
        return real_sync_down(params, *args, **kwargs)

    def spy_teams(params: Any, *args: Any, **kwargs: Any) -> Any:
        load_teams_calls[0] += 1
        return real_load_teams(params, *args, **kwargs)

    def spy_shares(params: Any, record_uids: Any, *args: Any, **kwargs: Any) -> Any:
        uid_list = list(record_uids)
        missing = [u for u in uid_list if "shares" not in (params.record_cache.get(u) or {})]
        if missing:
            effective_share_fetches.append(missing)
        return real_get_shares(params, uid_list, *args, **kwargs)

    monkeypatch.setattr(api, "communicate_rest", fake_rest)
    monkeypatch.setattr("keepercommander.sync_down.api.communicate_rest", fake_rest)
    monkeypatch.setattr(api, "communicate", fake_communicate)
    monkeypatch.setattr(
        transport_helpers,
        "_bounded_subprocess_run",
        lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("unexpected subprocess")),
    )

    # First derive authoritative reference records via a baseline unbatched single-shot hydration.
    import contextlib
    import io

    ref_params = harness["make_params"]()
    real_sync_down(ref_params)
    real_load_teams(ref_params)
    real_get_shares(ref_params, list(expected_uids))
    from keepercommander.commands.folder import FolderListCommand
    from keepercommander.commands.record import RecordGetUidCommand

    from keeper_manifest.providers._commander_cli_helpers import _record_from_get

    ls_cmd = FolderListCommand()
    ls_buf = io.StringIO()
    with contextlib.redirect_stdout(ls_buf):
        ls_parsed = vars(ls_cmd.get_parser().parse_args(["--format", "json", "--", folder_uid]))
        ls_res = ls_cmd.execute(ref_params, **ls_parsed)
        transport_helpers._write_command_result(ls_buf, ls_res)
    ls_entries = json.loads(ls_buf.getvalue())

    get_cmd = RecordGetUidCommand()
    reference_records = []
    for entry in ls_entries:
        if isinstance(entry, dict) and entry.get("type") == "record":
            uid_s = str(entry["uid"])
            listing = dict(entry)
            listing.setdefault("folder_uid", folder_uid)
            get_buf = io.StringIO()
            with contextlib.redirect_stdout(get_buf):
                get_parsed = vars(
                    get_cmd.get_parser().parse_args(["--format", "json", "--", uid_s])
                )
                get_res = get_cmd.execute(ref_params, **get_parsed)
                transport_helpers._write_command_result(get_buf, get_res)
            rec_obj = _record_from_get(json.loads(get_buf.getvalue()), listing_entry=listing)
            assert rec_obj is not None
            owners_map = getattr(ref_params, "record_owner_cache", None)
            if isinstance(owners_map, Mapping):
                from dataclasses import replace

                owner_verified = getattr(owners_map.get(uid_s), "owner", None) is True
                cached_entry = (getattr(ref_params, "record_cache", None) or {}).get(uid_s)
                cached_rev = (
                    cached_entry.get("revision") if isinstance(cached_entry, Mapping) else None
                )
                rec_obj = replace(
                    rec_obj,
                    owned=owner_verified,
                    revision=cached_rev,
                    payload={**rec_obj.payload, "_vault_owner_verified": owner_verified},
                )
            reference_records.append(rec_obj)
    assert len(reference_records) == 50
    share_rpc_batches.clear()

    # Now exercise CommanderCliProvider.discover() with spies installed.
    monkeypatch.setattr(api, "sync_down", spy_sync)
    monkeypatch.setattr(api, "load_available_teams", spy_teams)
    monkeypatch.setattr(api, "get_record_shares", spy_shares)

    provider = _make_cli_provider(monkeypatch, folder_uid=folder_uid)
    provider._manifest_source = {"schema": "keeper-vault.v1", "records": []}
    provider._keeper_params = harness["make_params"]()

    discovered_cold = provider.discover()
    assert len(discovered_cold) == 50
    assert discovered_cold == reference_records
    assert sync_calls[0] == 1
    assert load_teams_calls[0] <= 1
    assert len(share_rpc_batches) == 1
    assert set(share_rpc_batches[0]) == expected_uids
    assert len(effective_share_fetches) == 1
    assert set(effective_share_fetches[0]) == expected_uids

    # Warm repeat on the same fresh context performs 0 extra sync_down or share RPCs.
    discovered_warm = provider.discover()
    assert discovered_warm == reference_records
    assert sync_calls[0] == 1
    assert len(share_rpc_batches) == 1
    assert load_teams_calls[0] <= 1


def test_km22_discover_rehydrates_on_invalidation_ttl_force_failure_and_context_switch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Invalidation, TTL expiry, force=True, sync_down failure, and A->B->A switch force fresh hydration."""
    from keepercommander import api, utils

    from keeper_manifest.providers._commander_mixins import _shared as shared_mod

    harness_a = _build_synthetic_vault_harness(
        6, title_prefix="Gen1", folder_bytes=b"LIVE_CTRL_FLDR_A"
    )
    harness_b = _build_synthetic_vault_harness(
        4, title_prefix="FolderB", folder_bytes=b"LIVE_CTRL_FLDR_B"
    )
    active_raw = [harness_a["full_response"].SerializeToString()]
    fail_next_sync = [False]
    sync_count = [0]
    share_batches: list[int] = []

    real_sync_down = api.sync_down

    def fake_rest(
        _params: Any,
        request: Any,
        endpoint: str,
        *,
        rs_type: Any = None,
        **_kw: Any,
    ) -> Any:
        if endpoint == "vault/sync_down":
            if fail_next_sync[0]:
                raise RuntimeError("transient vault sync failure")
            out = rs_type()
            out.ParseFromString(active_raw[0])
            return out
        if endpoint in ("vault/get_record_types", "vault/get_change_key_types"):
            return rs_type()
        if endpoint == "vault/get_records_details":
            share_batches.append(len(request.recordUid))
            out = rs_type()
            for uid_b in request.recordUid:
                info = out.recordDataWithAccessInfo.add()
                info.recordUid = uid_b
            return out
        raise AssertionError(f"Unexpected REST endpoint: {endpoint}")

    def spy_sync(params: Any, *args: Any, **kwargs: Any) -> Any:
        sync_count[0] += 1
        return real_sync_down(params, *args, **kwargs)

    monkeypatch.setattr(api, "communicate_rest", fake_rest)
    monkeypatch.setattr("keepercommander.sync_down.api.communicate_rest", fake_rest)
    monkeypatch.setattr(
        api,
        "communicate",
        lambda _p, _rq, **_kw: {"result": "success", "teams": []},
    )
    monkeypatch.setattr(api, "sync_down", spy_sync)

    now = [500.0]
    monkeypatch.setattr(shared_mod.time, "monotonic", lambda: now[0])

    provider = _make_cli_provider(monkeypatch, folder_uid=harness_a["folder_uid"])
    provider._manifest_source = {"schema": "keeper-vault.v1", "records": []}
    params = harness_a["make_params"]()
    provider._keeper_params = params

    # 1. Cold discover: 1 sync_down + 1 batched share RPC (6 UIDs).
    rows1 = provider.discover()
    assert len(rows1) == 6 and rows1[0].title.startswith("Gen1 ")
    assert sync_count[0] == 1
    assert share_batches == [6]

    # 2. Failed forced sync_down leaves session unready so next discover() retries and recovers.
    fail_next_sync[0] = True
    with pytest.raises(RuntimeError, match="transient vault sync failure"):
        provider._ensure_vault_synced(params, force=True)
    assert sync_count[0] == 2

    fail_next_sync[0] = False
    active_raw[0] = harness_a["build_full_response"]("Gen2").SerializeToString()
    params.sync_down_token = b""
    rows2 = provider.discover()
    assert len(rows2) == 6 and rows2[0].title.startswith("Gen2 ")
    assert sync_count[0] == 3
    assert share_batches == [6, 6]

    # 3. Post-mutation cache invalidation forces fresh sync_down & share batch.
    shared_mod._invalidate_sync_down_cache(params)
    active_raw[0] = harness_a["build_full_response"]("Gen3").SerializeToString()
    params.sync_down_token = b""
    rows3 = provider.discover()
    assert len(rows3) == 6 and rows3[0].title.startswith("Gen3 ")
    assert sync_count[0] == 4
    assert share_batches == [6, 6, 6]

    # 4. TTL expiry on _ensure_vault_synced forces fresh sync_down.
    now[0] += 120.0
    assert provider._ensure_vault_synced(params, ttl_seconds=30.0) is True
    assert sync_count[0] == 5

    # 5. Context switch A -> B -> A (folder_uid switch on same params) forces fresh sync_down each leg.
    active_raw[0] = harness_b["full_response"].SerializeToString()
    params.sync_down_token = b""
    provider._folder_uid = harness_b["folder_uid"]
    rows_b = provider.discover()
    assert len(rows_b) == 4 and rows_b[0].title.startswith("FolderB ")
    assert sync_count[0] == 6
    assert share_batches[-1] == 4

    active_raw[0] = harness_a["build_full_response"]("Gen4").SerializeToString()
    params.sync_down_token = b""
    provider._folder_uid = harness_a["folder_uid"]
    rows_a_back = provider.discover()
    assert len(rows_a_back) == 6 and rows_a_back[0].title.startswith("Gen4 ")
    assert sync_count[0] == 7
    assert share_batches[-1] == 6
    assert utils.base64_url_encode(b"LIVE_CTRL_FLDR_A") == harness_a["folder_uid"]


def test_km22_discover_paces_batched_shares_and_initial_teams_then_skips_warm_discover(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cold discover() paces sync_down, batched get_record_shares, and load_available_teams; warm skips all."""
    from keepercommander import api

    import keeper_manifest._obs as obs
    from keeper_manifest.providers import _commander_pace as pace_mod

    harness = _build_synthetic_vault_harness(4, title_prefix="PacedDisc")
    full_raw = harness["full_response"].SerializeToString()
    pace_calls = [0]
    remote_pace_counts: list[tuple[str, int]] = []
    now = [600.0]

    pace_mod.reset_pace_clocks_for_tests()
    monkeypatch.setattr(pace_mod.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(pace_mod.time, "sleep", lambda s: now.__setitem__(0, now[0] + max(0.0, s)))

    orig_pace = pace_mod.pace_before_commander_api

    def spy_pace() -> None:
        pace_calls[0] += 1
        orig_pace()

    monkeypatch.setattr(pace_mod, "pace_before_commander_api", spy_pace)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.pam_core.pace_before_commander_api",
        spy_pace,
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins.transport.pace_before_commander_api",
        spy_pace,
    )

    def fake_rest(_p: Any, request: Any, endpoint: str, *, rs_type: Any = None, **_kw: Any) -> Any:
        if endpoint in {"vault/sync_down", "vault/get_records_details"}:
            remote_pace_counts.append((endpoint, pace_calls[0]))
        if endpoint == "vault/sync_down":
            out = rs_type()
            out.ParseFromString(full_raw)
            return out
        if endpoint in ("vault/get_record_types", "vault/get_change_key_types"):
            return rs_type()
        if endpoint == "vault/get_records_details":
            out = rs_type()
            for u_b in request.recordUid:
                info = out.recordDataWithAccessInfo.add()
                info.recordUid = u_b
            return out
        raise AssertionError(f"Unexpected REST endpoint: {endpoint}")

    def fake_comm(_p: Any, request: dict[str, Any], **_kw: Any) -> dict[str, Any]:
        remote_pace_counts.append((str(request.get("command")), pace_calls[0]))
        return {"result": "success", "teams": []}

    monkeypatch.setattr(api, "communicate_rest", fake_rest)
    monkeypatch.setattr("keepercommander.sync_down.api.communicate_rest", fake_rest)
    monkeypatch.setattr(api, "communicate", fake_comm)

    provider = _make_cli_provider(monkeypatch, folder_uid=harness["folder_uid"])
    provider._manifest_source = {"schema": "keeper-vault.v1", "records": []}
    provider._keeper_params = harness["make_params"]()

    try:
        with obs.telemetry_scope() as tel, pace_mod.commander_pace_scope(pace_sec=0.05):
            cold = provider.discover()
            assert len(cold) == 4
            assert remote_pace_counts == [
                ("vault/sync_down", 1),
                ("vault/get_records_details", 2),
                ("get_available_teams", 3),
            ]
            assert pace_calls[0] == 3

            warm = provider.discover()
            assert warm == cold
            assert pace_calls[0] == 3
            snap = tel.snapshot()
    finally:
        pace_mod.reset_pace_clocks_for_tests()

    # Cold skipped 3 remaining gets; warm skipped ls + all 4 gets = 5 -> total 8.
    assert snap["counters"]["pace_skipped_local"] == 8
    assert snap["counters"]["pace_waits"] == 2
