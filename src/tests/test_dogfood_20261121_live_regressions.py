"""Unit regression tests for fixes discovered during 2026-11-21 live MSP dogfood re-verification."""

from __future__ import annotations

import sys
import types
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from keeper_manifest.core.diff import (
    Change,
    ChangeKind,
    _compute_diff_fields_for_resource,
)
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.models_terraform import (
    TerraformIntegrationManifestV1,
    TerraformResourceMapping,
)
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.sealed import find_credential_values
from keeper_manifest.providers._commander_handlers.enterprise import EnterpriseHandler
from keeper_manifest.providers._commander_handlers.msp import MspHandler
from keeper_manifest.providers._commander_handlers.sharing import SharingHandler
from keeper_manifest.providers.terraform_provider import (
    GENERATED_TF,
    TerraformProvider,
    render_terraform_hcl,
)


def test_sealed_exempts_boolean_and_numeric_policy_enforcements() -> None:
    """PY-17 companion: boolean/numeric policy values (e.g. allow_secrets_manager: true) must not trigger secret scanner."""
    doc = {
        "schema": "keeper-enterprise.v1",
        "enforcements": [
            {"key": "allow_secrets_manager", "value": True},
            {"key": "minimum_pbkd_password_length", "value": 16},
            {"key": "require_two_factor_token", "value": False},
        ],
    }
    findings = find_credential_values(doc)
    assert findings == []

    # Real string secret values on key/value pairs must still be caught.
    bad_doc = {
        "schema": "keeper-enterprise.v1",
        "enforcements": [
            {"key": "webhook_secret", "value": "super-secret-value-123"},
        ],
    }
    assert len(find_credential_values(bad_doc)) == 1


def test_diff_database_credentials_vault_login_diff_converges() -> None:
    """PY-12 companion: non-PAM vault record types with generate:true and empty fileRef converge to 0 drift."""
    desired = {
        "title": "Reverify DB",
        "type": "databaseCredentials",
        "login": "db_admin",
        "password": {"generate": True},
    }
    live = LiveRecord(
        keeper_uid="REC123",
        resource_type="databaseCredentials",
        title="Reverify DB",
        payload={
            "title": "Reverify DB",
            "type": "databaseCredentials",
            "login": "db_admin",
            "password": "GeneratedSecretValue99!",  # pragma: allowlist secret
            "fileRef": [],
        },
        marker={"uid_ref": "db.reverify", "resource_type": "databaseCredentials"},
    )
    diff = _compute_diff_fields_for_resource(
        resource_type="databaseCredentials",
        live=live,
        payload=desired,
        vault_login_diff=True,
        uid_ref="db.reverify",
    )
    assert diff == []


def test_terraform_provider_providerless_convergence(tmp_path: Path) -> None:
    """TF-09/TF-10 companion: provider-less workspace converges CREATE -> NOOP -> UPDATE."""
    manifest = TerraformIntegrationManifestV1(
        schema="keeper-terraform.v1",
        resource_mappings=[
            TerraformResourceMapping(
                keeper_manifest_family="pam-environment.v1",
                tf_resource_type="keeper_pam_machine",
                direction="keeper_manifest_source",
            )
        ],
    )
    provider = TerraformProvider(workdir=tmp_path)

    # 1. Missing generated file -> CREATE
    p1 = provider.plan(manifest)
    assert len(p1.creates) == 1
    assert len(p1.noops) == 0

    # 2. Matching generated file without .terraform/ -> NOOP
    (tmp_path / GENERATED_TF).write_text(
        render_terraform_hcl(manifest), encoding="utf-8", newline="\n"
    )
    p2 = provider.plan(manifest)
    assert len(p2.creates) == 0
    assert len(p2.updates) == 0
    assert len(p2.noops) == 1

    # 3. Drifted manifest without .terraform/ -> UPDATE
    manifest_v2 = TerraformIntegrationManifestV1(
        schema="keeper-terraform.v1",
        resource_mappings=[
            TerraformResourceMapping(
                keeper_manifest_family="pam-environment.v1",
                tf_resource_type="keeper_pam_database",
                direction="keeper_manifest_source",
            )
        ],
    )
    p3 = provider.plan(manifest_v2)
    assert len(p3.updates) == 1
    assert len(p3.creates) == 0


def test_with_mc_context_reentrant_by_name_after_enterprise_mutated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PY-05 companion: re-entering with_mc_context using the same MC name works after SwitchToMc mutates params.enterprise."""
    fake_msp_mod = types.ModuleType("keepercommander.commands.msp")
    fake_msp_mod.current_mc_id = None  # type: ignore[attr-defined]
    fake_msp_mod.mc_params_dict = {}  # type: ignore[attr-defined]

    msp_params = types.SimpleNamespace(
        server="keepersecurity.com",
        config={"server": "keepersecurity.com"},
        enterprise={
            "managed_companies": [
                {"mc_enterprise_id": 358193, "name": "dogfood-20261121-py"},
                {"mc_enterprise_id": 358194, "name": "dogfood-20261121-kpr"},
            ]
        },
    )
    mc_params_358193 = types.SimpleNamespace(enterprise={"nodes": [{"node_id": 1}]})
    switch_calls: list[str] = []

    class FakeSwitchToMcCommand:
        def execute(self, params: Any, mc: str) -> None:
            switch_calls.append(mc)
            # Simulate Commander replacing params.enterprise with the MC tree (no managed_companies key)
            params.enterprise = {"nodes": [{"node_id": 1}]}
            fake_msp_mod.current_mc_id = 358193  # type: ignore[attr-defined]
            fake_msp_mod.mc_params_dict[358193] = mc_params_358193  # type: ignore[attr-defined]

    class FakeSwitchToMspCommand:
        def execute(self, params: Any) -> None:
            fake_msp_mod.current_mc_id = None  # type: ignore[attr-defined]

    fake_msp_mod.SwitchToMcCommand = FakeSwitchToMcCommand  # type: ignore[attr-defined]
    fake_msp_mod.SwitchToMspCommand = FakeSwitchToMspCommand  # type: ignore[attr-defined]

    fake_kc = types.ModuleType("keepercommander")
    fake_kc_cmds = types.ModuleType("keepercommander.commands")
    fake_kc_cmds.msp = fake_msp_mod  # type: ignore[attr-defined]
    fake_kc.commands = fake_kc_cmds  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "keepercommander", fake_kc)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", fake_kc_cmds)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.msp", fake_msp_mod)

    handler = MspHandler(
        get_keeper_params=lambda: msp_params,
        with_keeper_session_refresh=lambda fn: fn(),
        discover_managed_companies=lambda: [],
        invalidate_keeper_params=lambda: None,
    )

    seen_inner: list[Any] = []

    def outer(p_outer: Any) -> str:
        assert p_outer is mc_params_358193
        # RT-22 (0c830305): unverified string-name re-entry after enterprise cache mutation is refused.
        with pytest.raises(CapabilityError, match="nested switch-to-mc"):
            handler.with_mc_context("DOGFOOD-20261121-PY", lambda _: None)
        # Numeric ID string is also unverified without int type once parent cache is unavailable.
        with pytest.raises(CapabilityError, match="nested switch-to-mc"):
            handler.with_mc_context("358193", lambda _: None)
        # Exact int ID re-entry remains allowed.
        handler.with_mc_context(358193, lambda p_inner: seen_inner.append(p_inner))
        # Nested switch to a DIFFERENT MC must still be rejected
        with pytest.raises(CapabilityError, match="nested switch-to-mc"):
            handler.with_mc_context("dogfood-20261121-kpr", lambda _: None)
        return "ok"

    assert handler.with_mc_context("dogfood-20261121-py", outer) == "ok"
    assert switch_calls == ["358193"]
    assert seen_inner == [mc_params_358193]
    assert fake_msp_mod.current_mc_id is None


def test_sharing_sole_owner_revoke_deferred_only_when_parent_sf_deleted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PY-13 companion: sole-owner self-removal is skipped only when parent shared_folder is deleted in same plan."""
    from keepercommander.commands.folder import FolderRemoveCommand

    from keeper_manifest.core.metadata import encode_marker
    from tests.sharing_native_fixtures import add_owned_folder, install_owner_reader, native_params

    install_owner_reader(monkeypatch)
    params = native_params()
    add_owned_folder(params, "PRJ_UID", "Project", shared=False)
    add_owned_folder(params, "SF1", "Team SF", shared=True)
    params.folder_cache["SF1"].parent_uid = "PRJ_UID"
    params.folder_cache["PRJ_UID"].subfolders.append("SF1")
    params.root_folder.subfolders.remove("SF1")
    params.subfolder_record_cache = {"PRJ_UID": set(), "SF1": set()}
    owner_state = types.SimpleNamespace(_get_keeper_params=lambda: params)
    sole_owner_err = CapabilityError(
        reason=(
            "in-process keeper share-folder -a remove -e admin@example.com -f SF1 failed: "
            "CommandError: share-folder: Cannot remove yourself from this shared folder: "
            "no other participant has manage users and manage records permission."
        )
    )
    deleted_folders: list[str] = []
    deleted_sidecars: list[tuple[str, str]] = []

    def native_delete(_command, active, **parsed):
        assert active is params and parsed["pattern"] == ["SF1"]
        deleted_folders.append("SF1")
        params.folder_cache.pop("SF1")
        params.shared_folder_cache.pop("SF1")
        params.subfolder_record_cache.pop("SF1")
        params.folder_cache["PRJ_UID"].subfolders.remove("SF1")

    monkeypatch.setattr(FolderRemoveCommand, "execute", native_delete)

    def _make_handler() -> SharingHandler:
        sidecars = [
            LiveRecord(
                keeper_uid="SF1",
                title="Team SF",
                resource_type="sharing_shared_folder",
                folder_uid="PRJ_UID",
                payload={"uid_ref": "sf.team", "keeper_uid": "SF1", "path": "Team SF"},
                marker=encode_marker(
                    uid_ref="sf.team",
                    manifest="sharing_test",
                    resource_type="sharing_shared_folder",
                ),
            )
        ]

        def remove_sidecar(uid_ref: str, resource_type: str) -> None:
            deleted_sidecars.append((uid_ref, resource_type))
            sidecars[:] = [
                row
                for row in sidecars
                if (row.marker or {}).get("uid_ref") != uid_ref
                or row.resource_type != resource_type
            ]

        return SharingHandler(
            run_cmd=lambda args: "",
            get_folder_uid=lambda: "PRJ_UID",
            set_folder_uid=lambda uid: None,
            resolve_folder_uid_by_path=lambda p: None,
            get_manifest_name=lambda: "sharing_test",
            get_manifest_source=lambda: None,
            state_owner=owner_state,
            ensure_operator_project_folder=lambda **_kw: "PRJ_UID",
            create_user_folder=lambda **kw: "F1",
            create_shared_folder=lambda **kw: "SF1",
            delete_folder=lambda *, path_or_uid: deleted_folders.append(path_or_uid),
            discover_marker_records=lambda: [],
            discover_sharing_sidecars_route=lambda: list(sidecars),
            vault_add_login_record=lambda after: "R1",
            write_marker=lambda uid, m: None,
            batch_commands_scope=lambda: MagicMock(),
            ensure_keepercommander_version_for_apply=lambda: None,
            revoke_folder_grantee_route=lambda **kw: (_ for _ in ()).throw(sole_owner_err),
            sharing_delete_sidecar_route=remove_sidecar,
            sharing_sidecar_for_route=lambda uid_ref, rt: None,
            discover_sharing_sidecars_cached_route=lambda: [],
        )

    acl_del = Change(
        kind=ChangeKind.DELETE,
        resource_type="sharing_share_folder",
        uid_ref="sf.team:admin@example.com",
        title="sf.team:admin@example.com",
        keeper_uid="SF1",
        manifest_name="sharing_test",
        before={
            "shared_folder_uid": "SF1",
            "shared_folder_uid_ref": "keeper-vault-sharing:shared_folders:sf.team",
            "kind": "grantee",
            "grantee": {"kind": "user", "user_email": "admin@example.com"},
        },
    )
    sf_del = Change(
        kind=ChangeKind.DELETE,
        resource_type="sharing_shared_folder",
        uid_ref="sf.team",
        title="Team SF",
        keeper_uid="SF1",
        manifest_name="sharing_test",
        before={"keeper_uid": "SF1", "path": "Team SF"},
    )

    # Case 1: Both ACL and parent SF deleted in same plan -> succeeds cleanly.
    plan_both = Plan(manifest_name="sharing_test", changes=[acl_del, sf_del])
    outcomes = _make_handler().apply_sharing_plan(plan_both, dry_run=False)
    assert len(outcomes) == 2
    assert deleted_folders == ["SF1"]
    assert ("sf.team:admin@example.com", "sharing_share_folder") in deleted_sidecars
    assert ("sf.team", "sharing_shared_folder") in deleted_sidecars

    # Case 2: Only ACL deleted (parent SF kept) -> must still raise CapabilityError.
    add_owned_folder(params, "SF1", "Team SF", shared=True)
    params.folder_cache["SF1"].parent_uid = "PRJ_UID"
    params.folder_cache["PRJ_UID"].subfolders.append("SF1")
    params.root_folder.subfolders.remove("SF1")
    params.subfolder_record_cache["SF1"] = set()
    plan_acl_only = Plan(manifest_name="sharing_test", changes=[acl_del])
    with pytest.raises(CapabilityError, match="no other participant"):
        _make_handler().apply_sharing_plan(plan_acl_only, dry_run=False)


def test_drift_watch_accepts_6_key_plan_summary() -> None:
    """MSP-01/E2E companion: drift_watch validates both 5-key and 6-key (with skip) plan summaries."""
    dw_path = Path(__file__).resolve().parents[1] / "keeper-manifest-drift-watch"
    if str(dw_path) not in sys.path:
        sys.path.insert(0, str(dw_path))
    from keeper_manifest_drift_watch.drift_watch import _validate_plan_envelope

    payload_6 = {
        "schema": "keeper-plan-result.v1",
        "manifest_name": "demo",
        "warnings": [],
        "order": [],
        "summary": {
            "create": 0,
            "update": 0,
            "delete": 0,
            "conflict": 0,
            "noop": 0,
            "skip": 2,
        },
        "changes": [],
    }
    summary, _fp = _validate_plan_envelope(payload_6, returncode=0, manifest_path="demo.yaml")
    assert summary["noop"] == 0
    assert summary["skip"] == 2


def test_role_enforcement_string_bool_converges_to_zero_drift() -> None:
    """PY-05/PY-17 live companion: Commander 'true'/'false' enforcement strings match YAML bools."""
    from keeper_manifest.core.domains.enterprise.enterprise_diff import _role_enforcement_delta

    before, after = _role_enforcement_delta(
        {
            "allow_secrets_manager": "true",  # pragma: allowlist secret
            "require_two_factor": "false",
        },  # pragma: allowlist secret
        {"allow_secrets_manager": True, "require_two_factor": False},
    )
    assert before == {}
    assert after == {}

    before2, after2 = _role_enforcement_delta(
        {"allow_secrets_manager": "false"},  # pragma: allowlist secret
        {"allow_secrets_manager": True},
    )
    assert before2 == {"allow_secrets_manager": "false"}  # pragma: allowlist secret
    assert after2 == {"allow_secrets_manager": True}


def test_apply_role_enforcements_suppresses_commander_stdout(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """MSP-01/PY-05 companion: EnterpriseRoleCommand stdout table must not leak into apply --json."""
    from keeper_manifest.providers._commander_handlers import enterprise as ent_mod

    class NoisyRoleCmd:
        def execute(self, params: Any, **kwargs: Any) -> None:
            print("Role ID: 12345\nRole Name: TestRole")

    monkeypatch.setattr(ent_mod, "enterprise_role_command_class", lambda: NoisyRoleCmd)
    monkeypatch.setattr(ent_mod, "_ensure_enterprise_snapshot_for_role_enforcement", lambda p: None)

    fake_params = types.SimpleNamespace(enterprise={"roles": [{"role_id": 12345}]})
    handler = EnterpriseHandler(
        get_keeper_params=lambda: fake_params,
        with_keeper_session_refresh=lambda fn: fn(),
        with_mc_context=lambda mc, fn: fn(fake_params),
        apply_enterprise_plan_inner=lambda *a, **kw: [],
        apply_role_enforcements=lambda r, f: None,
        ensure_keepercommander_version_for_apply=lambda: None,
    )
    handler.apply_role_enforcements("TestRole", ["allow_secrets_manager:true"])
    captured = capsys.readouterr()
    assert captured.out == ""


def test_enterprise_nested_node_path_parent_and_team_role_ref_remap_zero_drift() -> None:
    """PY-08/PY-10 live companion: nested node parent_node paths and team role_uid_refs/restrict_* converge to 0 drift."""
    from keeper_manifest.core.domains.enterprise.enterprise_diff import compute_enterprise_diff
    from keeper_manifest.core.models_enterprise import EnterpriseManifestV1
    from keeper_manifest.providers._commander.enterprise import (
        _enterprise_manifest_from_commander_rows,
    )

    live_doc = _enterprise_manifest_from_commander_rows(
        nodes=[
            {"node_id": 100, "name": "root", "parent_node": ""},
            {"node_id": 200, "name": "Eng", "parent_node": "root"},
            {"node_id": 201, "name": "Sec", "parent_node": "root\\Eng"},
        ],
        users=[],
        roles=[{"role_id": 300, "name": "Ops", "node": "root\\Eng", "visible_below": True}],
        teams=[
            {
                "team_uid": "T1",
                "name": "Platform",
                "node": "root\\Eng",
                "roles": ["Ops"],
                "restricts": "",
            }
        ],
    )
    sec_row = next(n for n in live_doc["nodes"] if n["name"] == "Sec")
    assert sec_row["parent_uid_ref"] == "keeper-enterprise:nodes:node.200"

    manifest = EnterpriseManifestV1.model_validate(
        {
            "schema": "keeper-enterprise.v1",
            "nodes": [
                {"uid_ref": "node.eng", "name": "Eng"},
                {
                    "uid_ref": "node.sec",
                    "name": "Sec",
                    "parent_uid_ref": "keeper-enterprise:nodes:node.eng",
                },
            ],
            "roles": [
                {
                    "uid_ref": "role.ops",
                    "name": "Ops",
                    "node_uid_ref": "keeper-enterprise:nodes:node.eng",
                    "visible_below": True,
                }
            ],
            "teams": [
                {
                    "uid_ref": "team.plat",
                    "name": "Platform",
                    "node_uid_ref": "keeper-enterprise:nodes:node.eng",
                    "role_uid_refs": ["keeper-enterprise:roles:role.ops"],
                }
            ],
        }
    )
    from keeper_manifest.core.metadata import encode_marker

    for blk, rt in (
        ("nodes", "enterprise_node"),
        ("roles", "enterprise_role"),
        ("teams", "enterprise_team"),
    ):
        for row in live_doc.get(blk) or []:
            row["marker"] = encode_marker(
                uid_ref=str(row["uid_ref"]),
                manifest="ent3c",
                resource_type=rt,
            )
    changes = compute_enterprise_diff(manifest, live_doc, manifest_name="ent3c")
    non_skip = [c for c in changes if c.kind is not ChangeKind.SKIP]
    assert all(c.kind is ChangeKind.NOOP for c in non_skip), [
        (c.uid_ref, c.kind, c.before, c.after) for c in non_skip
    ]
