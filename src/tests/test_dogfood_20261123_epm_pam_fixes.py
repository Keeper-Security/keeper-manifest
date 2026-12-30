"""Regression tests for 2026-11-23 EPM, PAM, MSP, KSM-ref, and sealed interop fixes."""

from __future__ import annotations

import datetime as dt
import json
import subprocess
import sys
import types
from pathlib import Path
from typing import Any

import pytest
import yaml
from click.testing import CliRunner

import keeper_manifest.cli.cmd_audit_refs as cmd_audit_refs
from keeper_manifest.auth._config_probe import (
    discover_commander_config,
    resolve_commander_config_env,
)
from keeper_manifest.cli._plan_context_helpers import _epm_policy_live_rules_from_snapshot
from keeper_manifest.cli.main import main
from keeper_manifest.core import MspManifestV1
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.msp.msp_diff import _addons_drift, compute_msp_diff
from keeper_manifest.core.domains.pam.epm_diff import compute_epm_diff, compute_epm_policy_diff
from keeper_manifest.core.domains.pam.models_epm import (
    EpmManifestV1,
    EpmPolicyManifestV1,
    load_epm_manifest,
    load_epm_policy_manifest,
)
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.locks import LockIntent, extract_lock_intents
from keeper_manifest.core.manifest import load_declarative_manifest
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers import commander_cli
from keeper_manifest.providers._commander_cli_helpers import _field_drift
from keeper_manifest.providers._commander_mixins.workflow_epm_epm import _epm_collection_kwargs
from keeper_manifest.providers.commander_cli import CommanderCliProvider

UID_A = "AbCdEfGhIjKlMnOpQrStUv"
UID_B = "ZyXwVuTsRqPoNmLkJiHgFe"


def _make_epm_provider(monkeypatch: pytest.MonkeyPatch) -> tuple[CommanderCliProvider, Any]:
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    params = types.SimpleNamespace(enterprise={"nodes": []})
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda op: op())
    provider._manifest_source = {}
    return provider, params


def _install_fake_pedm(monkeypatch: pytest.MonkeyPatch, **attrs: Any) -> None:
    kc = types.ModuleType("keepercommander")
    cmds = types.ModuleType("keepercommander.commands")
    pedm = types.ModuleType("keepercommander.commands.pedm")
    pedm_admin = types.ModuleType("keepercommander.commands.pedm.pedm_admin")
    setattr(kc, "__path__", [])
    setattr(cmds, "__path__", [])
    setattr(pedm, "__path__", [])
    setattr(kc, "commands", cmds)
    setattr(cmds, "pedm", pedm)
    setattr(pedm, "pedm_admin", pedm_admin)
    for key, val in attrs.items():
        setattr(pedm_admin, key, val)
    monkeypatch.setitem(sys.modules, "keepercommander", kc)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", cmds)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.pedm", pedm)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.pedm.pedm_admin", pedm_admin)


# ── 1. P0: EPM policy assign *, 0-drift replan, keeper_uid, --allow-delete ───


def test_epm_policy_create_assigns_wildcard_and_returns_real_uid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, _params = _make_epm_provider(monkeypatch)
    assigned_calls: list[dict[str, Any]] = []

    class FakeAdd:
        def execute(self, _params: Any, **kwargs: Any) -> None:
            print(
                f'Successfully created policy "{kwargs["policy_name"]}" '
                "with Policy ID: POL_UID_12345678"
            )

    class FakeAssign:
        def execute(self, _params: Any, **kwargs: Any) -> None:
            assigned_calls.append(kwargs)

    _install_fake_pedm(
        monkeypatch,
        PedmPolicyAddCommand=FakeAdd,
        PedmPolicyAssignCommand=FakeAssign,
    )
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="cmd-justify",
        resource_type="epm_policy_rule",
        title="fix23-py-cmd-justify",
        after={
            "name": "fix23-py-cmd-justify",
            "policy_type": "command",
            "control": ["justify"],
            "status": "enforce",
            "enable": "on",
        },
    )
    plan = Plan("fix23-manifest", [change], ["cmd-justify"])
    outcomes = provider.apply_epm_policy_plan(plan)

    assert len(outcomes) == 1
    assert outcomes[0].action == "create"
    assert outcomes[0].keeper_uid == "POL_UID_12345678"
    # Omitted collections/target_groups must NOT auto-assign ["*"] (all agents).
    assert assigned_calls == []

    # Explicit collections: ["*"] assigns wildcard as declared.
    explicit_change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="cmd-justify-all",
        resource_type="epm_policy_rule",
        title="fix23-py-cmd-justify-all",
        after={
            "name": "fix23-py-cmd-justify-all",
            "policy_type": "command",
            "control": ["justify"],
            "status": "enforce",
            "enable": "on",
            "collections": ["*"],
        },
    )
    explicit_outcomes = provider.apply_epm_policy_plan(
        Plan("fix23-manifest", [explicit_change], ["cmd-justify-all"])
    )
    assert explicit_outcomes[0].keeper_uid == "POL_UID_12345678"
    assert assigned_calls == [{"policy": ["POL_UID_12345678"], "collection": ["*"]}]


def test_epm_policy_create_explicit_empty_collections_skips_assign(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, _params = _make_epm_provider(monkeypatch)
    assigned_calls: list[dict[str, Any]] = []

    class FakeAdd:
        def execute(self, _params: Any, **kwargs: Any) -> None:
            print(
                f'Successfully created policy "{kwargs["policy_name"]}" '
                "with Policy ID: POL_UID_EMPTY_1"
            )

    class FakeAssign:
        def execute(self, _params: Any, **kwargs: Any) -> None:
            assigned_calls.append(kwargs)

    _install_fake_pedm(
        monkeypatch,
        PedmPolicyAddCommand=FakeAdd,
        PedmPolicyAssignCommand=FakeAssign,
    )
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="cmd-empty-cols",
        resource_type="epm_policy_rule",
        title="cmd-empty-cols",
        after={
            "name": "cmd-empty-cols",
            "policy_type": "command",
            "control": ["justify"],
            "status": "enforce",
            "enable": "on",
            "collections": [],
        },
    )
    outcomes = provider.apply_epm_policy_plan(Plan("empty-cols", [change], ["cmd-empty-cols"]))

    assert len(outcomes) == 1
    assert outcomes[0].action == "create"
    assert assigned_calls == []


def test_epm_policy_create_explicit_empty_collections_does_not_fall_through_to_target_groups(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, _params = _make_epm_provider(monkeypatch)
    assigned_calls: list[dict[str, Any]] = []

    class FakeAdd:
        def execute(self, _params: Any, **kwargs: Any) -> None:
            print(
                f'Successfully created policy "{kwargs["policy_name"]}" '
                "with Policy ID: POL_UID_EMPTY_2"
            )

    class FakeAssign:
        def execute(self, _params: Any, **kwargs: Any) -> None:
            assigned_calls.append(kwargs)

    _install_fake_pedm(
        monkeypatch,
        PedmPolicyAddCommand=FakeAdd,
        PedmPolicyAssignCommand=FakeAssign,
    )
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="cmd-empty-cols-tg",
        resource_type="epm_policy_rule",
        title="cmd-empty-cols-tg",
        after={
            "name": "cmd-empty-cols-tg",
            "policy_type": "command",
            "control": ["justify"],
            "status": "enforce",
            "enable": "on",
            "collections": [],
            "target_groups": ["should-not-assign"],
        },
    )
    outcomes = provider.apply_epm_policy_plan(
        Plan("empty-cols-tg", [change], ["cmd-empty-cols-tg"])
    )

    assert len(outcomes) == 1
    assert outcomes[0].action == "create"
    assert assigned_calls == []


def test_epm_policy_zero_drift_for_pascal_case_control_order_and_enable_off(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, _params = _make_epm_provider(monkeypatch)

    class FakeList:
        def execute(self, _params: Any, **_kwargs: Any) -> str:
            return json.dumps(
                [
                    {
                        "policy_uid": "UID_ELEV_1",
                        "policy_name": "p-elev",
                        "policy_type": "PrivilegeElevation",
                        "status": "enforce",
                        "controls": "NOTIFY, JUSTIFICATION",
                        "collections": ["*"],
                    },
                    {
                        "policy_uid": "UID_CMD_2",
                        "policy_name": "p-cmd",
                        "policy_type": "CommandLine",
                        "status": "enforce",
                        "controls": "AUDIT, APPROVAL",
                        "collections": ["*"],
                    },
                    {
                        "policy_uid": "UID_FILE_3",
                        "policy_name": "p-file",
                        "policy_type": "FileAccess",
                        "status": "off",
                        "controls": "DENY",
                        "collections": ["*"],
                    },
                    {
                        "policy_uid": "UID_LP_4",
                        "policy_name": "p-lp",
                        "policy_type": "LeastPrivilege",
                        "status": "monitor",
                        "controls": "MFA, ALLOW",
                        "collections": ["*"],
                    },
                ]
            )

    _install_fake_pedm(monkeypatch, PedmPolicyListCommand=FakeList)
    manifest = load_epm_policy_manifest(
        {
            "schema": "epm-policy.v1",
            "name": "drift-free",
            "policies": [
                {
                    "name": "p-elev",
                    "policy_type": "elevation",
                    "status": "enforce",
                    "control": ["justify", "notify"],
                    "enable": "on",
                },
                {
                    "name": "p-cmd",
                    "policy_type": "command",
                    "status": "enforce",
                    "control": ["approval", "audit"],
                    "enable": "on",
                },
                {
                    "name": "p-file",
                    "policy_type": "file_access",
                    "status": "monitor_and_notify",
                    "control": ["deny"],
                    "enable": "off",
                },
                {
                    "name": "p-lp",
                    "policy_type": "least_privilege",
                    "status": "monitor",
                    "control": ["allow", "mfa"],
                    "enable": "on",
                },
            ],
        }
    )

    snapshot = provider.discover_epm_policies(manifest)
    live_rules, conflicts = _epm_policy_live_rules_from_snapshot(
        snapshot, manifest, manifest_name=manifest.name
    )
    assert conflicts == []
    changes = compute_epm_policy_diff(manifest, live_rules, manifest_name=manifest.name)

    assert len(changes) == 4
    assert all(ch.kind is ChangeKind.NOOP for ch in changes)
    assert [ch.keeper_uid for ch in changes] == [
        "UID_ELEV_1",
        "UID_CMD_2",
        "UID_FILE_3",
        "UID_LP_4",
    ]


def test_epm_policy_allow_delete_preserves_keeper_uid_and_marker() -> None:
    manifest = load_epm_policy_manifest(
        {
            "schema": "epm-policy.v1",
            "name": "delete-test",
            "policies": [
                {
                    "uid_ref": "keep-1",
                    "name": "keep-1",
                    "policy_type": "command",
                    "control": ["justify"],
                }
            ],
        }
    )
    snapshot = {
        "policies": [
            {
                "uid_ref": "keep-1",
                "keeper_uid": "UID_KEEP",
                "name": "keep-1",
                "policy_type": "command",
                "control": ["justify"],
                "status": "enforce",
                "enable": "on",
                "marker": {
                    "manager": "keeper-manifest",
                    "manifest": "delete-test",
                    "uid_ref": "keep-1",
                },
            },
            {
                "uid_ref": "drop-owned",
                "keeper_uid": "UID_DROP",
                "name": "drop-owned",
                "policy_type": "command",
                "control": ["deny"],
                "status": "enforce",
                "enable": "on",
                "marker": {
                    "manager": "keeper-manifest",
                    "manifest": "delete-test",
                    "uid_ref": "drop-owned",
                },
            },
            {
                "uid_ref": "unmanaged-pol",
                "keeper_uid": "UID_UNMANAGED",
                "name": "unmanaged-pol",
                "policy_type": "elevation",
                "control": ["allow"],
                "status": "enforce",
            },
        ]
    }
    live_rules, conflicts = _epm_policy_live_rules_from_snapshot(
        snapshot, manifest, manifest_name=manifest.name
    )
    assert conflicts == []
    changes = compute_epm_policy_diff(
        manifest, live_rules, manifest_name=manifest.name, allow_delete=True
    )
    by_ref = {ch.uid_ref: ch for ch in changes}
    assert by_ref["keep-1"].kind is ChangeKind.NOOP
    assert by_ref["keep-1"].keeper_uid == "UID_KEEP"
    assert by_ref["drop-owned"].kind is ChangeKind.DELETE
    assert by_ref["drop-owned"].keeper_uid == "UID_DROP"
    assert by_ref["unmanaged-pol"].kind is ChangeKind.SKIP


# ── 2. P1: keeper-epm.v1 watchlists kwargs & extended blocks validation ──────


def test_epm_watchlist_kwargs_use_commander_type_and_data() -> None:
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="wl.dev-tools",
        resource_type="epm_watchlist",
        title="Dev Tools",
        after={
            "uid_ref": "wl.dev-tools",
            "name": "Dev Tools",
            "description": "Approved binaries",
            "policy_type": "allowlist",
            "entries": ["/usr/bin/git", "/usr/bin/make"],
        },
    )
    kwargs = _epm_collection_kwargs(change, for_update=False)
    assert kwargs["type"] == 102
    assert "Name=Dev Tools" in kwargs["data"]
    assert "Description=Approved binaries" in kwargs["data"]
    assert "PolicyType=allowlist" in kwargs["data"]
    assert any(item.startswith("Entries=") for item in kwargs["data"])
    assert "collection_type" not in kwargs
    assert "collection_value" not in kwargs

    upd_kwargs = _epm_collection_kwargs(
        Change(
            kind=ChangeKind.UPDATE,
            uid_ref="wl.dev-tools",
            resource_type="epm_watchlist",
            title="Dev Tools",
            keeper_uid="COLL_UID_1",
            after={"name": "Dev Tools v2", "policy_type": "allowlist"},
        ),
        for_update=True,
    )
    assert upd_kwargs == {"collection": "COLL_UID_1", "name": "Dev Tools v2", "type": 102}


def test_keeper_epm_v1_accepts_extended_blocks_and_target_mc() -> None:
    doc = {
        "schema": "keeper-epm.v1",
        "name": "extended-epm",
        "target_mc": 999001,
        "deployments": [{"uid_ref": "dep.1", "name": "Lab Deployment"}],
        "agents": [{"uid_ref": "ag.1", "name": "win2022"}],
        "approvals": [],
        "collection_links": [],
        "watchlists": [
            {
                "uid_ref": "wl.1",
                "name": "wl-1",
                "policy_type": "allowlist",
                "entries": ["git.exe"],
            }
        ],
    }
    model = load_epm_manifest(doc)
    assert isinstance(model, EpmManifestV1)
    assert model.target_mc == 999001
    assert len(model.deployments) == 1
    assert len(model.agents) == 1


# ── 3. P1: target_mc routing, KEEPER_COMMANDER_CONFIG & keeper-run --json ────


def test_epm_policy_target_mc_routes_through_with_mc_context(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, _params = _make_epm_provider(monkeypatch)
    mc_params = types.SimpleNamespace(enterprise={"enterprise_id": 999001, "nodes": []})
    switched_mcs: list[Any] = []

    def fake_with_mc(mc: Any, fn: Any) -> Any:
        switched_mcs.append(mc)
        return fn(mc_params)

    monkeypatch.setattr(provider, "_with_mc_context", fake_with_mc)

    class FakeList:
        def execute(self, params_arg: Any, **_kwargs: Any) -> str:
            assert params_arg is mc_params
            return "[]"

    _install_fake_pedm(monkeypatch, PedmPolicyListCommand=FakeList)
    manifest = load_epm_policy_manifest(
        {
            "schema": "epm-policy.v1",
            "name": "mc-targeted",
            "target_mc": 999001,
            "policies": [{"name": "mc-pol", "control": ["audit"]}],
        }
    )
    assert isinstance(manifest, EpmPolicyManifestV1)
    live = provider.discover_epm_policies(manifest)
    assert live == {"policies": []}
    assert switched_mcs == [999001]


def test_config_probe_respects_keeper_commander_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_file = tmp_path / "mc-cmd.json"
    cfg_file.write_text(json.dumps({"user": "epm@example.com"}), encoding="utf-8")
    monkeypatch.delenv("KEEPER_CONFIG", raising=False)
    monkeypatch.setenv("KEEPER_COMMANDER_CONFIG", str(cfg_file))
    monkeypatch.setenv("KEEPER_MANIFEST_ALLOW_CONFIG_AUTODISCOVERY", "0")

    assert resolve_commander_config_env() == str(cfg_file)
    path, loaded = discover_commander_config()
    assert path == str(cfg_file)
    assert loaded == {"user": "epm@example.com"}


def test_keeper_run_json_uses_format_json_for_epm_and_fails_on_unrecognized_args(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.cli._report import runner as keeper_runner

    calls: list[list[str]] = []

    def fake_passthrough(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(list(argv))
        return subprocess.CompletedProcess(args=argv, returncode=0, stdout="[]\n", stderr="")

    monkeypatch.setattr(keeper_runner, "run_keeper_passthrough", fake_passthrough)
    res = CliRunner().invoke(
        main,
        ["--provider", "commander", "keeper-run", "--json", "epm policy list"],
    )
    assert res.exit_code == 0, res.output
    assert calls == [["epm", "policy", "list", "--format", "json"]]

    # Verify fallback retry when --json is rejected by a non-epm Commander command.
    retry_calls: list[list[str]] = []

    def fake_retry(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        retry_calls.append(list(argv))
        if "--json" in argv:
            return subprocess.CompletedProcess(
                args=argv, returncode=0, stdout="", stderr="unrecognized arguments: --json\n"
            )
        return subprocess.CompletedProcess(args=argv, returncode=0, stdout="[]\n", stderr="")

    monkeypatch.setattr(keeper_runner, "run_keeper_passthrough", fake_retry)
    res2 = CliRunner().invoke(
        main,
        ["--provider", "commander", "keeper-run", "--json", "audit-log"],
    )
    assert res2.exit_code == 0, res2.output
    assert retry_calls == [["audit-log", "--json"], ["audit-log", "--format", "json"]]


# ── 4. P1: PAM privatePEMKey drift, flat-rate MSP, audit-refs/env, sealed ───


def test_field_drift_accepts_private_pem_key_camel_case_readback() -> None:
    pem = "-----BEGIN RSA PRIVATE KEY-----\nTEST\n-----END RSA PRIVATE KEY-----"  # pragma: allowlist secret
    expected = {"login": "ubuntu", "private_pem_key": pem}
    observed = {"login": "ubuntu", "privatePEMKey": pem}
    assert _field_drift(expected, observed) == {}


def test_msp_flat_rate_addons_zero_live_seats_produce_zero_drift() -> None:
    live_addons = [
        {"name": "compliance_report", "seats": 0},
        {"name": "secrets_manager", "seats": 0},
        {"name": "endpoint_privilege_manager", "seats": 25},
    ]
    desired_addons = [
        {"name": "compliance_report", "seats": 25},
        {"name": "secrets_manager", "seats": 25},
        {"name": "endpoint_privilege_manager", "seats": 25},
    ]
    assert _addons_drift(live_addons, desired_addons, allow_removal=False) is False

    manifest = MspManifestV1.model_validate(
        {
            "schema": "msp-environment.v1",
            "name": "msp-test",
            "managed_companies": [
                {
                    "name": "epm-dogfood-20261123",
                    "plan": "enterprise_plus",
                    "seats": 25,
                    "addons": desired_addons,
                }
            ],
        }
    )
    live = [
        {
            "name": "epm-dogfood-20261123",
            "plan": "enterprise_plus",
            "seats": 25,
            "file_plan": None,
            "addons": live_addons,
            "manager": "msp-test",
            "mc_enterprise_id": 999001,
        }
    ]
    changes = compute_msp_diff(manifest, live)
    assert [ch.kind for ch in changes] == [ChangeKind.NOOP]


def test_audit_refs_and_env_detect_private_key_and_passphrase_ksm_refs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest_file = tmp_path / "ksm_sub.yaml"
    manifest_file.write_text(
        f"""\
schema: pam-environment.v1
version: "1"
name: ksm-sub-test
users:
  - uid_ref: usr.ubuntu
    type: pamUser
    title: ubuntu-key
    login: ubuntu
    private_key_ksm_ref: "{UID_A}:text:privatePEMKey"
  - uid_ref: usr.passphrase
    type: pamUser
    title: key-pass
    login: admin
    passphrase_ksm_ref: "{UID_B}:password"
""",
        encoding="utf-8",
    )
    findings = cmd_audit_refs.scan_ksm_refs(manifest_file)
    found_uids = {f.uid for f in findings}
    assert found_uids == {UID_A, UID_B}

    monkeypatch.setattr(cmd_audit_refs, "check_ksm_uid", lambda _uid: True)
    res_audit = CliRunner().invoke(
        main, ["--provider", "commander", "audit-refs", str(manifest_file)]
    )
    assert res_audit.exit_code == 0, res_audit.output
    assert f"{UID_A} VALID" in res_audit.output
    assert f"{UID_B} VALID" in res_audit.output

    res_env = CliRunner().invoke(
        main, ["--provider", "mock", "env", "--manifest", str(manifest_file)]
    )
    assert res_env.exit_code == 0, res_env.output
    assert "USR_UBUNTU_PRIVATE_KEY=********" in res_env.output
    assert "USR_PASSPHRASE_PASSPHRASE=********" in res_env.output


def test_rust_sealed_yaml11_datetime_and_on_off_loads_cleanly(tmp_path: Path) -> None:
    # Unquoted ISO timestamp & YAML 1.1 on/off as emitted by serde_yaml.
    raw = """\
schema: pam-environment.v1
version: "1"
name: rust-sealed-interop
sealed: true
lock:
  mode: enforce
  unlock: gitops
  sealed_at: 2026-11-23T01:48:59Z
resources:
  - uid_ref: res.win
    type: pamMachine
    title: win-box
    host: 10.16.9.190
    port: 3389
    pam_settings:
      options:
        connections: on
        tunneling: on
        rotation: off
      port_forward:
        use_specified_local_port: true
        local_port: 13389
        allow_keeper_rdp_proxy: true
        allow_keeper_ssh_proxy: false
        allow_keeper_db_proxy: false
"""
    path = tmp_path / "rust-sealed.yaml"
    path.write_text(raw, encoding="utf-8")

    # Direct LockIntent tolerance for datetime objects
    intent = LockIntent.from_dict(
        {"mode": "enforce", "sealed_at": dt.datetime(2026, 11, 23, 1, 48, 59, tzinfo=dt.UTC)},
        source="manifest",
    )
    assert intent.sealed_at == "2026-11-23T01:48:59Z"

    from keeper_manifest.core.manifest_loader import read_manifest_document_with_locks

    doc, intents = read_manifest_document_with_locks(path)
    assert intents[None].sealed_at == "2026-11-23T01:48:59Z"
    assert doc["resources"][0]["pam_settings"]["options"]["connections"] == "on"
    assert doc["resources"][0]["pam_settings"]["options"]["rotation"] == "off"

    # Also verify extract_lock_intents directly on raw parsed mapping with datetime sealed_at
    raw_parsed = yaml.safe_load(raw)
    _, direct_intents = extract_lock_intents(raw_parsed)
    assert direct_intents[None].sealed_at == "2026-11-23T01:48:59Z"

    manifest = load_declarative_manifest(path)
    pf = manifest.resources[0].pam_settings.port_forward
    assert pf is not None
    assert pf.use_specified_local_port is True
    assert pf.local_port == 13389
    assert pf.allow_keeper_rdp_proxy is True


def test_pam_config_new_hydrates_root_folder_when_none(monkeypatch: pytest.MonkeyPatch) -> None:
    provider, _ = _make_epm_provider(monkeypatch)
    fake_params = types.SimpleNamespace(
        session_token="tok", root_folder=None
    )  # pragma: allowlist secret
    sync_calls: list[Any] = []

    def fake_sync_down(params: Any) -> None:
        sync_calls.append(params)
        params.root_folder = types.SimpleNamespace(subfolders=[])

    class FakeParser:
        def parse_args(self, _argv: list[str]) -> Any:
            return types.SimpleNamespace(config_type="local", title="cfg-1")

    class FakeCmd:
        def get_parser(self) -> FakeParser:
            return FakeParser()

        def execute(self, params: Any, **_kwargs: Any) -> str:
            assert params.root_folder is not None
            return "CFG_UID_1"

    kc_api = types.ModuleType("keepercommander.api")
    kc_api.sync_down = fake_sync_down  # type: ignore[attr-defined]
    kc_dr = types.ModuleType("keepercommander.commands.discoveryrotation")
    kc_dr.PAMConfigurationNewCommand = FakeCmd  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.api", kc_api)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.discoveryrotation", kc_dr)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: fake_params)

    out = provider._run_pam_config_new_in_process(
        ["pam", "config", "new", "--environment", "local", "--title", "cfg-1"]
    )
    assert len(sync_calls) == 1
    assert "CFG_UID_1" in out


# ── 5. Docs & Shared Schema Contract ─────────────────────────────────────────


def test_epm_policy_doc_shape_example_is_schema_valid() -> None:
    doc_path = Path(__file__).resolve().parents[2] / "docs" / "families" / "EPM_POLICY.md"
    text = doc_path.read_text(encoding="utf-8")
    assert "default_policies:" not in text.split("## Shape", 1)[1].split("## ", 1)[0]
    shape_section = text.split("## Shape", 1)[1].split("## ", 1)[0]
    yaml_block = shape_section.split("```yaml", 1)[1].split("```", 1)[0]
    parsed = yaml.safe_load(yaml_block)
    model = load_epm_policy_manifest(parsed)
    assert model.name == "acme-epm-policy"
    assert model.policies[0].collections == ["*"]


# ── 6. PY-EPM-01 & PY-CLI-01: Watchlist target_groups UID resolution + env CLI ──


def test_py_epm_01_target_groups_resolves_batch_preexisting_literal_and_wildcard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, params = _make_epm_provider(monkeypatch)
    params.session_token = "live-session-tok"  # pragma: allowlist secret

    uid_new_wl = "111111111111111111111A"
    uid_pre_wl = "222222222222222222222A"
    uid_literal = UID_A  # 22-char valid 16-byte base64url UID

    collections_store: list[Any] = [
        types.SimpleNamespace(
            collection_uid=uid_pre_wl,
            collection_type=102,
            collection_data={
                "Name": "preexisting-wl",
                "Description": "Pre-existing watchlist",
                "PolicyType": "allowlist",
                "Entries": json.dumps(["/usr/bin/curl"]),
            },
        )
    ]
    assigned_calls: list[dict[str, Any]] = []
    sync_calls: list[bool] = []

    class FakePlugin:
        class _Collections:
            @staticmethod
            def get_all_entities() -> list[Any]:
                return list(collections_store)

        class _Policies:
            @staticmethod
            def get_all_entities() -> list[Any]:
                return []

            @staticmethod
            def get_entity(_uid: str) -> Any:
                return None

        collections = _Collections()
        policies = _Policies()

        @staticmethod
        def sync_down() -> None:
            sync_calls.append(True)

    class FakeCollAdd:
        def execute(self, _params: Any, **kwargs: Any) -> None:
            data_map = dict(item.split("=", 1) for item in kwargs["data"])
            collections_store.append(
                types.SimpleNamespace(
                    collection_uid=uid_new_wl,
                    collection_type=kwargs["type"],
                    collection_data=data_map,
                )
            )

    class FakePolicyAdd:
        def execute(self, _params: Any, **kwargs: Any) -> None:
            print(
                f'Successfully created policy "{kwargs["policy_name"]}" '
                "with Policy ID: POL_UID_WL_87654321"
            )

    class FakePolicyAssign:
        def execute(self, _params: Any, **kwargs: Any) -> None:
            assigned_calls.append(kwargs)

    class FakePolicyList:
        def execute(self, _params: Any, **_kwargs: Any) -> str:
            return json.dumps(
                [
                    {
                        "policy_uid": "POL_UID_WL_87654321",
                        "policy_name": "qa23-fix-py-pol-wl",
                        "policy_type": "PrivilegeElevation",
                        "status": "enforce",
                        "controls": "ALLOW",
                        "collections": [uid_new_wl, uid_pre_wl, uid_literal, "*"],
                        "marker": {
                            "manager": "keeper-manifest",
                            "manifest": "wl-policy-batch",
                            "uid_ref": "pol.wl",
                        },
                    }
                ]
            )

    _install_fake_pedm(
        monkeypatch,
        PedmCollectionAddCommand=FakeCollAdd,
        PedmPolicyAddCommand=FakePolicyAdd,
        PedmPolicyAssignCommand=FakePolicyAssign,
        PedmPolicyListCommand=FakePolicyList,
    )
    kc_pedm = types.ModuleType("keepercommander.pedm")
    kc_admin_plugin = types.ModuleType("keepercommander.pedm.admin_plugin")
    kc_admin_plugin.get_pedm_plugin = lambda _p: FakePlugin()  # type: ignore[attr-defined]
    setattr(kc_pedm, "__path__", [])
    setattr(kc_pedm, "admin_plugin", kc_admin_plugin)
    setattr(sys.modules["keepercommander"], "pedm", kc_pedm)
    monkeypatch.setitem(sys.modules, "keepercommander.pedm", kc_pedm)
    monkeypatch.setitem(sys.modules, "keepercommander.pedm.admin_plugin", kc_admin_plugin)

    manifest = load_epm_manifest(
        {
            "schema": "keeper-epm.v1",
            "name": "wl-policy-batch",
            "watchlists": [
                {
                    "uid_ref": "wl.allow",
                    "name": "qa23-fix-py-wl-allow",
                    "description": "Allowed binaries",
                    "policy_type": "allowlist",
                    "entries": ["/usr/bin/git"],
                }
            ],
            "policies": [
                {
                    "uid_ref": "pol.wl",
                    "name": "qa23-fix-py-pol-wl",
                    "elevation_type": "auto",
                    "target_groups": [
                        "qa23-fix-py-wl-allow",
                        "preexisting-wl",
                        uid_literal,
                        "*",
                    ],
                }
            ],
        }
    )
    provider._manifest_source = manifest

    changes = compute_epm_diff(
        manifest, {"policies": [], "watchlists": []}, manifest_name="wl-policy-batch"
    )
    plan = Plan("wl-policy-batch", changes, [c.uid_ref or "" for c in changes])
    outcomes = provider.apply_epm_policy_plan(plan)

    assert [o.action for o in outcomes] == ["create", "create"]
    assert outcomes[0].keeper_uid == uid_new_wl
    assert outcomes[1].keeper_uid == "POL_UID_WL_87654321"
    assert sync_calls, "expected plugin.sync_down() after creating watchlist"
    assert len(assigned_calls) == 1
    assert assigned_calls[0]["policy"] == ["POL_UID_WL_87654321"]
    assert set(assigned_calls[0]["collection"]) == {uid_new_wl, uid_pre_wl, uid_literal, "*"}
    assert len(assigned_calls[0]["collection"]) == 4

    # Replan via live discovery must be 0-drift (NOOP for both managed watchlist and policy,
    # while pre-existing unmanaged watchlist is safely SKIPped).
    live_snapshot = provider.discover_epm_policies(manifest)
    replan_changes = compute_epm_diff(manifest, live_snapshot, manifest_name="wl-policy-batch")
    assert {c.uid_ref: c.kind for c in replan_changes} == {
        "wl.allow": ChangeKind.NOOP,
        "pol.wl": ChangeKind.NOOP,
        uid_pre_wl: ChangeKind.SKIP,
    }

    # Direct compute_epm_diff against raw collection UIDs and PEDM wildcard defaults (["*"])
    # for omitted target_users/application_patterns is also 0-drift.
    raw_live = {
        "watchlists": [
            {
                "uid_ref": "wl.allow",
                "keeper_uid": uid_new_wl,
                "name": "qa23-fix-py-wl-allow",
                "description": "Allowed binaries",
                "policy_type": "allowlist",
                "entries": ["/usr/bin/git"],
            }
        ],
        "policies": [
            {
                "uid_ref": "pol.wl",
                "keeper_uid": "POL_UID_WL_87654321",
                "name": "qa23-fix-py-pol-wl",
                "elevation_type": "auto",
                "target_users": ["*"],
                "target_groups": [uid_new_wl, "preexisting-wl", uid_literal, "*"],
                "application_patterns": ["*"],
            }
        ],
    }
    direct_replan = compute_epm_diff(manifest, raw_live, manifest_name="wl-policy-batch")
    assert [c.kind for c in direct_replan] == [ChangeKind.NOOP, ChangeKind.NOOP]

    # Genuine drift (missing a target group or concrete user filter on live) still triggers UPDATE.
    drifted_live = {
        "watchlists": raw_live["watchlists"],
        "policies": [{**raw_live["policies"][0], "target_groups": [uid_new_wl]}],
    }
    drift_changes = compute_epm_diff(manifest, drifted_live, manifest_name="wl-policy-batch")
    assert {c.uid_ref: c.kind for c in drift_changes} == {
        "wl.allow": ChangeKind.NOOP,
        "pol.wl": ChangeKind.UPDATE,
    }
    user_drifted_live = {
        "watchlists": raw_live["watchlists"],
        "policies": [{**raw_live["policies"][0], "target_users": ["alice"]}],
    }
    user_drift_changes = compute_epm_diff(
        manifest, user_drifted_live, manifest_name="wl-policy-batch"
    )
    assert {c.uid_ref: c.kind for c in user_drift_changes} == {
        "wl.allow": ChangeKind.NOOP,
        "pol.wl": ChangeKind.UPDATE,
    }

    # Unresolvable watchlist name fails cleanly with CapabilityError instead of Commander error.
    bad_change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="pol.bad",
        resource_type="epm_policy",
        title="qa23-fix-py-pol-bad",
        after={
            "name": "qa23-fix-py-pol-bad",
            "elevation_type": "auto",
            "target_groups": ["nonexistent-watchlist-name"],
        },
    )
    with pytest.raises(CapabilityError, match="could not be resolved to a PEDM collection UID"):
        provider.apply_epm_policy_plan(Plan("bad", [bad_change], ["pol.bad"]))


def test_py_cli_01_env_accepts_positional_and_flag_and_rejects_conflicts(tmp_path: Path) -> None:
    manifest_a = tmp_path / "a.yaml"
    manifest_b = tmp_path / "b.yaml"
    manifest_a.write_text(
        f"""\
schema: pam-environment.v1
version: "1"
name: env-cli-a
users:
  - uid_ref: usr.a
    type: pamUser
    title: user-a
    login: ubuntu
    private_key_ksm_ref: "{UID_A}:text:privatePEMKey"
""",
        encoding="utf-8",
    )
    manifest_b.write_text(
        f"""\
schema: pam-environment.v1
version: "1"
name: env-cli-b
users:
  - uid_ref: usr.b
    type: pamUser
    title: user-b
    login: admin
    password_ksm_ref: "{UID_B}:password"
""",
        encoding="utf-8",
    )

    runner = CliRunner()
    res_pos = runner.invoke(main, ["--provider", "mock", "env", str(manifest_a)])
    res_flag = runner.invoke(main, ["--provider", "mock", "env", "--manifest", str(manifest_a)])
    assert res_pos.exit_code == 0, res_pos.output
    assert res_flag.exit_code == 0, res_flag.output
    assert res_pos.output == res_flag.output
    assert "USR_A_PRIVATE_KEY=********" in res_pos.output

    # Same file passed both ways succeeds cleanly.
    res_same = runner.invoke(
        main, ["--provider", "mock", "env", str(manifest_a), "--manifest", str(manifest_a)]
    )
    assert res_same.exit_code == 0, res_same.output
    assert res_same.output == res_pos.output

    # Conflicting paths fail cleanly with clear error message.
    res_conflict = runner.invoke(
        main, ["--provider", "mock", "env", str(manifest_a), "--manifest", str(manifest_b)]
    )
    assert res_conflict.exit_code != 0
    assert "conflicting manifest paths" in res_conflict.output.lower()

    # Nonexistent positional path fails cleanly with clear error message.
    res_missing = runner.invoke(main, ["--provider", "mock", "env", str(tmp_path / "missing.yaml")])
    assert res_missing.exit_code != 0
    assert "does not exist" in res_missing.output.lower()
