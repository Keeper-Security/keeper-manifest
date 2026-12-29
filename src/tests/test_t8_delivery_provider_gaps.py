"""T8 coverage for low-hit delivery provider and core plan paths."""

from __future__ import annotations

import subprocess
import sys
import types
from pathlib import Path
from typing import Any

import pytest
import yaml

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord
from keeper_manifest.core.metadata import encode_marker
from keeper_manifest.core.models_k8s_eso import K8sEsoManifestV1
from keeper_manifest.core.models_terraform import TERRAFORM_FAMILY, TerraformIntegrationManifestV1
from keeper_manifest.core.models_vault_sharing import VaultSharingManifestV1
from keeper_manifest.core.planner import Plan, build_plan
from keeper_manifest.core.vault_sharing_plan import (
    build_vault_sharing_changes,
    build_vault_sharing_plan,
    vault_sharing_apply_order,
)
from keeper_manifest.providers import k8s_eso_provider
from keeper_manifest.providers.commander_library_provider import (
    CommanderLibraryProvider,
    _CommanderSdkAdapter,
    _first_pam_config_name,
    _record_cache,
    _row_from_cached_record,
)
from keeper_manifest.providers.k8s_eso_provider import K8sEsoProvider
from keeper_manifest.providers.terraform_provider import (
    GENERATED_TF,
    TerraformProvider,
    _terraform_plan_has_changes,
    render_terraform_hcl,
)


def _sharing_manifest() -> VaultSharingManifestV1:
    return VaultSharingManifestV1.model_validate(
        {
            "schema": "keeper-vault-sharing.v1",
            "folders": [{"uid_ref": "folder.root", "path": "/Root", "color": "red"}],
            "shared_folders": [{"uid_ref": "sf.team", "path": "/Team"}],
            "share_records": [
                {
                    "uid_ref": "share.alice",
                    "record_uid_ref": "keeper-vault:records:db.root",
                    "user_email": "alice@example.com",
                    "permissions": {"can_edit": True, "can_share": False},
                }
            ],
            "share_folders": [
                {
                    "kind": "default",
                    "uid_ref": "sf.team.default",
                    "shared_folder_uid_ref": "keeper-vault-sharing:shared_folders:sf.team",
                    "target": "record",
                    "permissions": {"can_edit": False, "can_share": False},
                }
            ],
        }
    )


def test_vault_sharing_plan_orders_rows_groups_live_records_and_sets_delete_flag() -> None:
    manifest = _sharing_manifest()
    marker = encode_marker(
        uid_ref="folder.root",
        manifest="sharing-live",
        resource_type="sharing_folder",
    )
    live_records = [
        LiveRecord(
            keeper_uid="FOLDER_UID",
            title="/Root",
            resource_type="sharing_folder",
            # This row represents provider discovery of a natively owned
            # personal folder; its marker alone does not establish ownership.
            payload={
                "uid_ref": "folder.root",
                "path": "/Root",
                "color": "red",
                "_native_owner_verified": True,
            },
            marker=marker,
        ),
        LiveRecord(
            keeper_uid="IGNORED_UID",
            title="ignored",
            resource_type="login",
            payload={"uid_ref": "ignored"},
        ),
    ]

    changes = build_vault_sharing_changes(
        manifest,
        live_records,
        manifest_name="sharing-live",
        allow_delete=True,
    )
    plan = build_vault_sharing_plan(
        manifest,
        live_records,
        manifest_name="sharing-live",
        allow_delete=True,
    )

    assert vault_sharing_apply_order(manifest) == [
        "folder.root",
        "sf.team",
        "share.alice",
        "sf.team.default",
    ]
    assert getattr(plan, "allow_delete") is True
    assert plan.order == vault_sharing_apply_order(manifest)
    assert "folder.root" not in {change.uid_ref for change in changes}
    assert {change.uid_ref for change in changes} == {
        "sf.team",
        "share.alice",
        "sf.team.default",
    }


def _k8s_manifest() -> K8sEsoManifestV1:
    return K8sEsoManifestV1.model_validate(
        {
            "schema": "keeper-k8s-eso.v1",
            "eso_stores": [
                {
                    "name": "keeper-prod",
                    "ks_uid": "ksm-config",
                    "namespace": "apps",
                    "allowed_namespaces": ["apps"],
                }
            ],
            "external_secrets": [
                {
                    "name": "app-secret",
                    "store_ref": "keeper-prod",
                    "target_k8s_secret": "app-secret",
                    "data": [
                        {
                            "keeper_uid_ref": "CCCCCCCCCCCCCCCCCCCCCQ",
                            "remote_key": "password",
                            "property": "password",
                        }
                    ],
                }
            ],
        }
    )


def test_k8s_eso_plan_detects_noop_update_and_apply_dry_run_writes_yaml(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest = _k8s_manifest()
    provider = K8sEsoProvider()
    desired = k8s_eso_provider._desired_resources(manifest)
    live_external = dict(desired[1])
    live_external["spec"] = {"drift": True}
    monkeypatch.setattr(
        provider,
        "_read_live",
        lambda _manifest: {
            k8s_eso_provider._resource_key(desired[0]): desired[0],
            k8s_eso_provider._resource_key(desired[1]): live_external,
        },
    )

    plan = provider.plan(manifest)

    assert k8s_eso_provider.k8s_eso_apply_order(manifest) == [
        "ClusterSecretStore:keeper-prod",
        "ExternalSecret:apps/app-secret",
    ]
    assert [(change.kind, change.uid_ref) for change in plan.changes] == [
        (ChangeKind.NOOP, "ClusterSecretStore:keeper-prod"),
        (ChangeKind.UPDATE, "ExternalSecret:apps/app-secret"),
    ]
    assert plan.changes[1].keeper_uid == "apps/app-secret"

    calls: list[list[str]] = []
    rendered_docs: list[dict[str, Any]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        assert kwargs["timeout"] == k8s_eso_provider._KUBECTL_TIMEOUT_SECONDS
        calls.append(cmd)
        rendered_docs.extend(yaml.safe_load_all(Path(cmd[-1]).read_text(encoding="utf-8")))
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(k8s_eso_provider, "resolve_safe_keeper_executable", lambda _name: "kubectl")
    monkeypatch.setattr(
        k8s_eso_provider.km_exec.UserCommandExec,
        "resolve_and_audit",
        lambda argv, **_k: argv,
    )
    monkeypatch.setattr(
        k8s_eso_provider.km_exec.UserCommandExec,
        "run",
        lambda argv, **kw: fake_run(argv, **kw),
    )
    monkeypatch.setattr(k8s_eso_provider.subprocess, "run", fake_run)
    outcomes = provider.apply(plan, dry_run=True)

    assert calls == [["kubectl", "apply", "--dry-run=client", "-f", calls[0][-1]]]
    assert [doc["kind"] for doc in rendered_docs] == ["ExternalSecret"]
    assert [outcome.action for outcome in outcomes] == ["update"]
    assert all(outcome.details == {"dry_run": True, "tool": "kubectl"} for outcome in outcomes)


def test_k8s_eso_apply_errors_when_plan_has_no_source_manifest() -> None:
    plan = build_plan(
        "keeper-k8s-eso.v1",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="ExternalSecret:apps/app-secret",
                resource_type="ExternalSecret",
                title="app-secret",
                after={"kind": "ExternalSecret"},
            )
        ],
        ["ExternalSecret:apps/app-secret"],
    )

    with pytest.raises(CapabilityError, match="missing source manifest") as exc_info:
        K8sEsoProvider().apply(plan, dry_run=True)

    assert exc_info.value.resource_type == "keeper-k8s-eso.v1"


def _terraform_manifest() -> TerraformIntegrationManifestV1:
    return TerraformIntegrationManifestV1.model_validate(
        {
            "schema": TERRAFORM_FAMILY,
            "resource_mappings": [
                {
                    "keeper_manifest_family": "keeper-vault.v1",
                    "tf_resource_type": "keeper_record",
                    "direction": "keeper_manifest_source",
                }
            ],
        }
    )


def test_terraform_plan_apply_dry_run_and_change_parser(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    manifest = _terraform_manifest()
    provider = TerraformProvider(tmp_path)
    plan = provider.plan(manifest)

    assert [(change.kind, change.uid_ref) for change in plan.changes] == [
        (ChangeKind.CREATE, "keeper-vault.v1:keeper_record")
    ]
    assert "keeper_record" in render_terraform_hcl(manifest)
    assert _terraform_plan_has_changes('{"type":"change_summary","changes":{"add":1}}\n')
    assert _terraform_plan_has_changes('{"change":{"actions":["update"]}}\n')
    assert not _terraform_plan_has_changes('not-json\n{"actions":["no-op"]}\n')

    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        assert kwargs["cwd"] == tmp_path
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr("keeper_manifest.providers.terraform_provider.subprocess.run", fake_run)
    outcomes = provider.apply(plan, dry_run=True)

    assert calls == []
    assert not (tmp_path / GENERATED_TF).exists()
    assert outcomes == [
        ApplyOutcome(
            uid_ref="keeper-vault.v1:keeper_record",
            keeper_uid="",
            action="create",
            details={
                "dry_run": True,
                "file": str(tmp_path / GENERATED_TF),
                "tool": "terraform",
            },
        )
    ]


def test_terraform_plan_initialized_workspace_errors_are_capability_errors(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    (tmp_path / ".terraform").mkdir()
    manifest = _terraform_manifest()
    provider = TerraformProvider(tmp_path, allow_execution=True)

    def missing_terraform(*_args: Any, **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise FileNotFoundError("terraform")

    monkeypatch.setattr(
        "keeper_manifest.providers.terraform_provider.subprocess.run",
        missing_terraform,
    )

    with pytest.raises(CapabilityError, match="terraform not found"):
        provider.plan(manifest)


def test_commander_library_adapter_plan_outcomes_and_helper_edges(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    adapter = _CommanderSdkAdapter(config_file=None, timeout=1)
    deletes: list[str] = []
    monkeypatch.setattr(
        adapter,
        "_apply_pam_project",
        lambda *_args, **_kwargs: {"record_uid": "CREATED_UID"},
    )
    monkeypatch.setattr(adapter, "_delete_record", lambda keeper_uid: deletes.append(keeper_uid))
    plan = build_plan(
        "sdk",
        [
            Change(ChangeKind.CREATE, "pam.new", "pamMachine", "New", after={"title": "New"}),
            Change(
                ChangeKind.UPDATE,
                "pam.existing",
                "pamMachine",
                "Existing",
                keeper_uid="EXISTING_UID",
                after={"title": "Existing"},
            ),
            Change(
                ChangeKind.DELETE,
                "pam.old",
                "pamMachine",
                "Old",
                keeper_uid="OLD_UID",
            ),
            Change(
                ChangeKind.CONFLICT,
                "pam.conflict",
                "pamMachine",
                "Conflict",
                reason="blocked",
            ),
            Change(ChangeKind.NOOP, "pam.noop", "pamMachine", "Noop"),
        ],
        ["pam.new", "pam.existing", "pam.old"],
    )

    outcomes = adapter.apply_plan(plan, dry_run=False, manifest_source={"records": []})

    assert [(outcome.uid_ref, outcome.action, outcome.keeper_uid) for outcome in outcomes] == [
        ("pam.new", "create", "CREATED_UID"),
        ("pam.existing", "update", "EXISTING_UID"),
        ("pam.old", "delete", "OLD_UID"),
        ("pam.conflict", "conflict", ""),
        ("pam.noop", "noop", ""),
    ]
    assert deletes == ["OLD_UID"]

    with pytest.raises(CapabilityError, match="requires manifest_source"):
        adapter.apply_plan(
            build_plan(
                "sdk",
                [Change(ChangeKind.CREATE, "pam.missing", "pamMachine", "Missing")],
                ["pam.missing"],
            ),
            dry_run=True,
            manifest_source={},
        )

    assert _first_pam_config_name({"pam_configuration": {"title": "Primary"}}) is None
    assert _first_pam_config_name({"pam_configuration": [{"name": "List Config"}]}) is None
    assert (
        _first_pam_config_name({"pam_configuration": [{"keeper_uid": "CFG_UID_1_AAAAAAAAAAAA"}]})
        == "CFG_UID_1_AAAAAAAAAAAA"
    )
    assert _first_pam_config_name({"pam_configuration": []}) is None
    assert _record_cache(types.SimpleNamespace(record_cache={"UID": {"title": "Cached"}})) == [
        ("UID", {"title": "Cached"})
    ]
    assert _record_cache(types.SimpleNamespace(record_cache=[])) == []


def test_commander_library_row_loader_and_legacy_adapter_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeRecord:
        record_uid = "RID"
        title = "Loaded"
        record_type = "login"
        custom: list[object] = []
        fields: list[object] = []

    class FakeKeeperRecord:
        @staticmethod
        def load(_params: object, uid: str) -> FakeRecord:
            assert uid == "RID"
            return FakeRecord()

    keepercommander = types.ModuleType("keepercommander")
    vault = types.ModuleType("keepercommander.vault")
    vault.KeeperRecord = FakeKeeperRecord
    keepercommander.vault = vault
    monkeypatch.setitem(sys.modules, "keepercommander", keepercommander)
    monkeypatch.setitem(sys.modules, "keepercommander.vault", vault)

    loaded = _row_from_cached_record(object(), "RID", {"record_type": "login"})
    assert loaded["keeper_uid"] == "RID"
    assert loaded["title"] == "Loaded"
    assert loaded["record_type"] == "login"

    class LegacyAdapter:
        def apply_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
            return [
                ApplyOutcome(
                    uid_ref=plan.manifest_name,
                    keeper_uid="",
                    action="legacy",
                    details={"dry_run": dry_run},
                )
            ]

    monkeypatch.setenv("KEEPER_MANIFEST_LIBRARY_PROVIDER_LIVE", "1")
    provider = CommanderLibraryProvider(
        client=LegacyAdapter(),  # type: ignore[arg-type]
        manifest_source={"schema": "keeper-vault.v1"},
    )

    assert provider.apply_plan(Plan("legacy"), dry_run=True) == [
        ApplyOutcome(
            uid_ref="legacy",
            keeper_uid="",
            action="legacy",
            details={"dry_run": True},
        )
    ]


def _install_fake_keepercommander_sdk(
    monkeypatch: pytest.MonkeyPatch,
    *,
    session_token: str = "TOKEN",
    sync_down: Any | None = None,
) -> list[object]:
    login_calls: list[object] = []

    keepercommander = types.ModuleType("keepercommander")
    keepercommander.__path__ = []  # type: ignore[attr-defined]
    api = types.ModuleType("keepercommander.api")
    params_module = types.ModuleType("keepercommander.params")

    class FakeParams:
        def __init__(self, config_filename: str | None = None) -> None:
            self.config_filename = config_filename
            self.session_token = session_token

    def fake_login(params: object) -> None:
        login_calls.append(params)

    api.login = fake_login
    if sync_down is not None:
        api.sync_down = sync_down
    params_module.KeeperParams = FakeParams
    keepercommander.api = api
    keepercommander.params = params_module

    monkeypatch.setitem(sys.modules, "keepercommander", keepercommander)
    monkeypatch.setitem(sys.modules, "keepercommander.api", api)
    monkeypatch.setitem(sys.modules, "keepercommander.params", params_module)
    return login_calls


def test_commander_library_sdk_login_import_and_noninteractive_edges(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    adapter = _CommanderSdkAdapter(config_file=None, timeout=1)
    monkeypatch.setitem(sys.modules, "keepercommander", None)
    monkeypatch.setitem(sys.modules, "keepercommander.api", None)
    monkeypatch.setitem(sys.modules, "keepercommander.params", None)

    with pytest.raises(CapabilityError, match="keepercommander SDK unavailable"):
        adapter._params_or_login()

    adapter = _CommanderSdkAdapter(config_file="keeper.json", timeout=1)
    login_calls = _install_fake_keepercommander_sdk(monkeypatch, session_token="TOKEN")
    params = adapter._params_or_login()

    assert getattr(params, "config_filename") == "keeper.json"
    assert login_calls == [params]
    assert adapter._params_or_login() is params

    adapter = _CommanderSdkAdapter(config_file=None, timeout=1)
    _install_fake_keepercommander_sdk(monkeypatch, session_token="")
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(isatty=lambda: False))

    with pytest.raises(CapabilityError, match="no token in a non-interactive context"):
        adapter._params_or_login()


def test_commander_library_sdk_sync_down_legacy_signature(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[tuple[object, ...], dict[str, Any]]] = []

    def legacy_sync_down(*args: object, **kwargs: Any) -> None:
        calls.append((args, dict(kwargs)))
        if kwargs:
            raise TypeError("legacy sync_down")

    _install_fake_keepercommander_sdk(
        monkeypatch,
        session_token="TOKEN",
        sync_down=legacy_sync_down,
    )
    adapter = _CommanderSdkAdapter(config_file=None, timeout=1)

    params = adapter._sync_down(record_types=True)

    assert params is adapter._params
    assert calls == [((params,), {"record_types": True}), ((params,), {})]


def test_commander_library_sdk_apply_pam_project_create_extend_and_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers import commander_library_provider as library_provider

    adapter = _CommanderSdkAdapter(config_file=None, timeout=1)
    monkeypatch.setattr(adapter, "_params_or_login", lambda: "PARAMS")
    monkeypatch.setattr(
        library_provider,
        "to_pam_import_json",
        lambda _source: {
            "pam_configuration": [{"keeper_uid": "CFG_UID_1_AAAAAAAAAAAA", "title": "Cfg"}],
            "records": [],
        },
    )

    keepercommander = types.ModuleType("keepercommander")
    commands = types.ModuleType("keepercommander.commands")
    pam_import = types.ModuleType("keepercommander.commands.pam_import")
    edit = types.ModuleType("keepercommander.commands.pam_import.edit")
    extend = types.ModuleType("keepercommander.commands.pam_import.extend")
    for module in (keepercommander, commands, pam_import):
        module.__path__ = []  # type: ignore[attr-defined]

    calls: list[dict[str, Any]] = []

    class FakeImportCommand:
        def execute(self, params: object, **kwargs: Any) -> dict[str, str]:
            calls.append({"command": "import", "params": params, **kwargs})
            assert Path(kwargs["file_name"]).exists()
            return {"record_uid": "CREATED_UID"}

    class FakeExtendCommand:
        def execute(self, params: object, **kwargs: Any) -> dict[str, str]:
            calls.append({"command": "extend", "params": params, **kwargs})
            assert Path(kwargs["file_name"]).exists()
            return {"record_uid": "EXTENDED_UID"}

    edit.PAMProjectImportCommand = FakeImportCommand
    extend.PAMProjectExtendCommand = FakeExtendCommand
    monkeypatch.setitem(sys.modules, "keepercommander", keepercommander)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", commands)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.pam_import", pam_import)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.pam_import.edit", edit)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.pam_import.extend", extend)

    create_result = adapter._apply_pam_project(
        Plan("project"),
        {"schema": "pam-environment.v1"},
        dry_run=True,
        has_existing=False,
    )
    extend_result = adapter._apply_pam_project(
        Plan("project"),
        {"schema": "pam-environment.v1"},
        dry_run=False,
        has_existing=True,
    )

    assert create_result == {"record_uid": "CREATED_UID"}
    assert extend_result == {"record_uid": "EXTENDED_UID"}
    assert calls[0]["project_name"] == "project"
    assert calls[0]["dry_run"] is True
    assert calls[1]["config"] == "CFG_UID_1_AAAAAAAAAAAA"
    assert calls[1]["dry_run"] is False
    assert not Path(calls[0]["file_name"]).exists()
    assert not Path(calls[1]["file_name"]).exists()

    class BrokenImportCommand:
        def execute(self, _params: object, **_kwargs: Any) -> None:
            raise RuntimeError("pam rejected")

    edit.PAMProjectImportCommand = BrokenImportCommand
    with pytest.raises(CapabilityError, match="Commander SDK pam project apply failed"):
        adapter._apply_pam_project(
            Plan("project"),
            {"schema": "pam-environment.v1"},
            dry_run=False,
            has_existing=False,
        )

    kcm_import = types.ModuleType("keepercommander.commands.pam_import.kcm_import")

    class FakeKcmImportCommand:
        def execute(self, params: object, **kwargs: Any) -> dict[str, str]:
            calls.append({"command": "kcm-import", "params": params, **kwargs})
            return {"record_uid": "KCM_IMPORT_UID"}

    class FakeKcmCleanupCommand:
        def execute(self, params: object, **kwargs: Any) -> dict[str, str]:
            calls.append({"command": "kcm-cleanup", "params": params, **kwargs})
            return {"record_uid": "KCM_CLEANUP_UID"}

    kcm_import.PAMProjectKCMImportCommand = FakeKcmImportCommand
    kcm_import.PAMProjectKCMCleanupCommand = FakeKcmCleanupCommand
    monkeypatch.setitem(sys.modules, "keepercommander.commands.pam_import.kcm_import", kcm_import)
    monkeypatch.setattr(
        "keeper_manifest.providers.commander_version.supports_pam_project_kcm_commands",
        lambda: True,
    )

    kcm_import_result = adapter._apply_pam_project(
        Plan("project"),
        {"schema": "pam-environment.v1"},
        dry_run=True,
        has_existing=False,
        project_subcommand="kcm-import",
        command_kwargs={"db_host": "db.example", "output": "/tmp/out.json"},
    )
    kcm_cleanup_result = adapter._apply_pam_project(
        Plan("project"),
        {"schema": "pam-environment.v1"},
        dry_run=False,
        has_existing=False,
        project_subcommand="kcm-cleanup",
        command_kwargs={"config_uid": "CFG_UID"},
    )

    assert kcm_import_result == {"record_uid": "KCM_IMPORT_UID"}
    assert kcm_cleanup_result == {"record_uid": "KCM_CLEANUP_UID"}
    assert any(
        call.get("command") == "kcm-import" and call["project_name"] == "project" for call in calls
    )
    assert any(
        call.get("command") == "kcm-cleanup" and call["config_uid"] == "CFG_UID" for call in calls
    )


def test_commander_library_sdk_delete_record_base_fallback_and_missing_command(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    adapter = _CommanderSdkAdapter(config_file=None, timeout=1)
    owned_params = types.SimpleNamespace(
        record_owner_cache={"OLD_UID": types.SimpleNamespace(owner=True)}
    )
    monkeypatch.setattr(adapter, "_params_or_login", lambda: owned_params)

    keepercommander = types.ModuleType("keepercommander")
    commands = types.ModuleType("keepercommander.commands")
    record = types.ModuleType("keepercommander.commands.record")
    keepercommander.__path__ = []  # type: ignore[attr-defined]
    commands.__path__ = []  # type: ignore[attr-defined]
    calls: list[dict[str, Any]] = []

    class FakeRecordRemoveCommand:
        def execute(self, params: object, **kwargs: Any) -> None:
            calls.append({"params": params, **kwargs})

    record.RecordRemoveCommand = FakeRecordRemoveCommand
    monkeypatch.setitem(sys.modules, "keepercommander", keepercommander)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", commands)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.base", None)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.record", record)

    adapter._delete_record("OLD_UID")

    assert calls == [{"params": owned_params, "record": "OLD_UID", "force": True}]

    monkeypatch.setitem(sys.modules, "keepercommander.commands.record", None)
    with pytest.raises(CapabilityError, match="record delete command is unavailable"):
        adapter._delete_record("OLD_UID")
