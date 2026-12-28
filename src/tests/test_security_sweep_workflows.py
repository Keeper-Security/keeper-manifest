"""Security regression suite for workflow, EPM, USS, SaaS, sharing, and vault handlers (#37)."""

from __future__ import annotations

import base64
import copy
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord
from keeper_manifest.core.planner import Plan, build_plan
from keeper_manifest.providers import commander_cli
from keeper_manifest.providers._commander.saas import (
    _saas_remove_kwargs,
    _saas_update_kwargs,
)
from keeper_manifest.providers._commander.uss import _uss_add_kwargs
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    apply_ai_policy_plan,
    apply_cloud_jit_plan,
    apply_db_access_plan,
    apply_itsm_gate_plan,
    apply_slack_gate_plan,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_epm import (
    _EPM_MARKER_KEY,
    _epm_discover_watchlists,
    _epm_policy_uid_ref,
    apply_epm_policy_plan,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_jit import (
    apply_jit_dag_settings,
    remove_jit_dag_settings,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_saas import (
    apply_saas_rotation_plan,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_uss import (
    apply_secrets_sync_plan,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_workflow import (
    apply_connection_profile_m_plan,
    apply_workflow_gate_plan,
)
from keeper_manifest.providers.commander_cli import (
    _VAULT_SHARED_FOLDER_RESOURCE_TYPE,
    CommanderCliProvider,
)


def _uid(seed: int) -> str:
    raw = f"{seed:016d}".encode("ascii")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


UID_REC = _uid(1)
UID_REC_2 = _uid(2)
UID_CFG = _uid(3)
UID_SCRIPT = _uid(4)
UID_FOLDER = _uid(5)
UID_SF = _uid(6)
UID_POL = _uid(7)
UID_COLL = _uid(8)
UID_REQ = _uid(9)


def _owned_params(*owned_uids: str, enterprise: dict[str, Any] | None = None) -> SimpleNamespace:
    return SimpleNamespace(
        enterprise={"nodes": []} if enterprise is None else enterprise,
        record_cache={u: {"record_uid": u, "version": 3} for u in owned_uids},
        record_owner_cache={u: SimpleNamespace(owner=True) for u in owned_uids},
    )


def _provider_with_params(
    monkeypatch: pytest.MonkeyPatch,
    params: Any,
    *,
    folder_uid: str | None = UID_FOLDER,
    apply_manifest_path: str | None = None,
) -> CommanderCliProvider:
    monkeypatch.setattr(
        commander_cli, "resolve_safe_keeper_executable", lambda _bin: "/usr/bin/keeper"
    )
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.delenv("KEEPER_DECLARATIVE_FOLDER", raising=False)
    provider = CommanderCliProvider(
        folder_uid=folder_uid,
        apply_manifest_path=apply_manifest_path,
    )
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda fn: fn())
    return provider


# ---------------------------------------------------------------------------
# 1. S1 CLI-reachable sibling: slack-approval-gate.v1 audit alerts
# ---------------------------------------------------------------------------


def test_s1_slack_gate_numeric_id_preflight_duplicate_refusal_and_delete_cleanup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = _owned_params(UID_REC)
    wf_calls: list[tuple[str, dict[str, Any]]] = []
    alert_calls: list[tuple[str, dict[str, Any]]] = []
    alerts_store: list[dict[str, Any]] = [
        {"id": 1, "name": "existing-admin-alert", "recipients": []},
    ]

    class FakeWfCmd:
        def __init__(self, label: str) -> None:
            self._label = label

        def execute(self, _p: Any, **kw: Any) -> None:
            wf_calls.append((self._label, dict(kw)))

    fake_wf = ModuleType("keepercommander.commands.workflow.config_commands")
    fake_wf.WorkflowCreateCommand = lambda: FakeWfCmd("create")  # type: ignore[attr-defined]
    fake_wf.WorkflowUpdateCommand = lambda: FakeWfCmd("update")  # type: ignore[attr-defined]
    fake_wf.WorkflowDeleteCommand = lambda: FakeWfCmd("delete")  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.workflow.config_commands", fake_wf)

    class FakeAuditSettingMixin:
        @staticmethod
        def invalidate_alerts() -> None:
            return None

        @staticmethod
        def load_settings(_p: Any, reload: bool = False) -> dict[str, Any]:
            _ = reload
            return {"AuditAlertFilter": copy.deepcopy(alerts_store)}

    class FakeAlertAdd:
        def execute(self, _p: Any, **kw: Any) -> None:
            alert_calls.append(("add", dict(kw)))
            alerts_store.append({"id": 42, "name": kw["name"], "recipients": []})

    class FakeAlertEdit:
        def execute(self, _p: Any, **kw: Any) -> None:
            alert_calls.append(("edit", dict(kw)))
            for row in alerts_store:
                if str(row["id"]) == str(kw["target"]):
                    row["name"] = kw["name"]

    class FakeAlertRecipients:
        def execute(self, _p: Any, **kw: Any) -> None:
            alert_calls.append(("recip", dict(kw)))
            for row in alerts_store:
                if str(row["id"]) == str(kw["target"]):
                    row["recipients"] = [
                        {"id": 1, "name": kw["name"], "webhook": {"url": kw["webhook"]}}
                    ]

    class FakeAlertDelete:
        def execute(self, _p: Any, **kw: Any) -> None:
            alert_calls.append(("delete", dict(kw)))
            alerts_store[:] = [r for r in alerts_store if str(r["id"]) != str(kw["target"])]

    fake_alerts = ModuleType("keepercommander.commands.audit_alerts")
    fake_alerts.AuditSettingMixin = FakeAuditSettingMixin  # type: ignore[attr-defined]
    fake_alerts.AuditAlertAdd = FakeAlertAdd  # type: ignore[attr-defined]
    fake_alerts.AuditAlertEdit = FakeAlertEdit  # type: ignore[attr-defined]
    fake_alerts.AuditAlertRecipients = FakeAlertRecipients  # type: ignore[attr-defined]
    fake_alerts.AuditAlertDelete = FakeAlertDelete  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.audit_alerts", fake_alerts)

    provider = _provider_with_params(monkeypatch, params)
    hook_v1 = "https://hooks.slack.example/services/T1/B1/v1"
    hook_v2 = "https://hooks.slack.example/services/T1/B1/v2"

    # Numeric name "1" refused before workflow write (cannot hijack alert id=1).
    numeric_plan = build_plan(
        "slack",
        [
            Change(
                ChangeKind.CREATE,
                "g.num",
                "slack_gate",
                "1",
                after={"name": "1", "record_uid": UID_REC, "webhook_url": hook_v1},
            )
        ],
        ["g.num"],
    )
    with pytest.raises(CapabilityError, match="non-numeric"):
        apply_slack_gate_plan(provider, numeric_plan)
    assert wf_calls == []

    # Duplicate case-insensitive alert name refused before workflow write.
    dup_plan = build_plan(
        "slack",
        [
            Change(
                ChangeKind.CREATE,
                "g.dup",
                "slack_gate",
                "EXISTING-ADMIN-ALERT",
                after={
                    "name": "EXISTING-ADMIN-ALERT",
                    "record_uid": UID_REC,
                    "webhook_url": hook_v1,
                },
            )
        ],
        ["g.dup"],
    )
    with pytest.raises(CapabilityError, match="already exists"):
        apply_slack_gate_plan(provider, dup_plan)
    assert wf_calls == []

    # CREATE passes numeric target "42" (not name) to AuditAlertRecipients.
    create_plan = build_plan(
        "slack",
        [
            Change(
                ChangeKind.CREATE,
                "g.ok",
                "slack_gate",
                "secops-gate",
                after={"name": "secops-gate", "record_uid": UID_REC, "webhook_url": hook_v1},
            )
        ],
        ["g.ok"],
    )
    out_c = apply_slack_gate_plan(provider, create_plan)
    assert out_c[0].details["alert_id"] == "42"
    recip_call = next(kw for kind, kw in alert_calls if kind == "recip")
    assert recip_call["target"] == "42"

    # UPDATE passes numeric target "42" to AuditAlertEdit and AuditAlertRecipients.
    alert_calls.clear()
    upd_plan = build_plan(
        "slack",
        [
            Change(
                ChangeKind.UPDATE,
                "g.ok",
                "slack_gate",
                "secops-gate",
                keeper_uid=UID_REC,
                before={"name": "secops-gate", "record_uid": UID_REC, "webhook_url": hook_v1},
                after={"name": "secops-gate", "record_uid": UID_REC, "webhook_url": hook_v2},
            )
        ],
        ["g.ok"],
    )
    apply_slack_gate_plan(provider, upd_plan)
    assert ("edit", {"target": "42", "name": "secops-gate"}) in alert_calls
    recip_upd = next(kw for kind, kw in alert_calls if kind == "recip")
    assert recip_upd["target"] == "42"

    # DELETE removes associated webhook alert by numeric ID "42".
    alert_calls.clear()
    del_plan = build_plan(
        "slack",
        [
            Change(
                ChangeKind.DELETE,
                "g.ok",
                "slack_gate",
                "secops-gate",
                keeper_uid=UID_REC,
                before={"name": "secops-gate", "record_uid": UID_REC, "webhook_url": hook_v2},
            )
        ],
        ["g.ok"],
    )
    out_d = apply_slack_gate_plan(provider, del_plan)
    assert out_d[0].details["deleted_alert_id"] == "42"
    assert ("delete", {"target": "42", "force": True}) in alert_calls
    assert [r["id"] for r in alerts_store] == [1]


# ---------------------------------------------------------------------------
# 2. Part 2 #2: _vault_records.py attachments & rotation_scripts
# ---------------------------------------------------------------------------


def test_c2_attachments_and_rotation_scripts_enforce_canonical_owner_and_manifest_confinement(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    manifest_dir = tmp_path / "manifests"
    manifest_dir.mkdir()
    cwd_dir = tmp_path / "other_cwd"
    cwd_dir.mkdir()
    monkeypatch.chdir(cwd_dir)

    good_file = manifest_dir / "cert.pem"
    good_file.write_text("CERTDATA", encoding="utf-8")
    outside_file = tmp_path / "outside.pem"
    outside_file.write_text("SECRET", encoding="utf-8")
    symlink_file = manifest_dir / "link.pem"
    symlink_file.symlink_to(good_file)
    (cwd_dir / "cwd_only.pem").write_text("WRONG_ROOT", encoding="utf-8")

    monkeypatch.setattr("keepercommander.api.sync_down", lambda _p: None)
    monkeypatch.setattr(
        "keepercommander.attachment.prepare_attachment_download",
        lambda _p, _uid, _name: [
            SimpleNamespace(download_to_stream=lambda _params, sink: sink.write(b"CERTDATA"))
        ],
    )
    params = _owned_params(UID_REC, UID_SCRIPT)
    params.folder_cache = {
        UID_FOLDER: SimpleNamespace(
            uid=UID_FOLDER, type="user_folder", parent_uid="", subfolders=[]
        )
    }
    params.subfolder_record_cache = {UID_FOLDER: {UID_REC}}
    params.shared_folder_cache = {}
    params.session_token = "synthetic-tok"  # pragma: allowlist secret
    provider = _provider_with_params(
        monkeypatch,
        params,
        apply_manifest_path=str(manifest_dir / "vault.yaml"),
    )
    cmds: list[list[str]] = []

    import hashlib

    staged_bytes: list[bytes] = []

    def _run_with_backend_state(argv: list[str]) -> str:
        cmds.append(list(argv))
        if argv and argv[0] == "upload-attachment":
            file_tok = next(tok for tok in argv if tok.startswith("--file="))
            target = argv[argv.index("--") + 1]
            f_path = Path(file_tok.removeprefix("--file="))
            data = f_path.read_bytes()
            staged_bytes.append(data)
            params.record_cache[target]["attachments"] = [
                {
                    "name": f_path.name,
                    "size": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                }
            ]
        return ""

    monkeypatch.setattr(provider, "_run_cmd", _run_with_backend_state)

    # 1) Unowned live record (owned=False) is refused for upload-attachment.
    provider._manifest_source = {
        "resources": [{"uid_ref": "r1", "type": "pamMachine", "attachments": ["cert.pem"]}]
    }
    monkeypatch.setattr(
        provider,
        "discover",
        lambda: [
            LiveRecord(
                keeper_uid=UID_REC,
                title="Host",
                resource_type="pamMachine",
                marker={"uid_ref": "r1"},
                payload={},
                owned=False,
            )
        ],
    )
    with pytest.raises(CapabilityError, match="native ownership is unverified"):
        provider._apply_resource_attachments([])
    assert cmds == []

    # 2) Symlink inside manifest_dir is refused; cwd-relative file outside manifest_dir is refused.
    monkeypatch.setattr(
        provider,
        "discover",
        lambda: [
            LiveRecord(
                keeper_uid=UID_REC,
                title="Host",
                resource_type="pamMachine",
                marker={"uid_ref": "r1"},
                payload={},
                owned=True,
            )
        ],
    )
    provider._manifest_source = {
        "resources": [{"uid_ref": "r1", "type": "pamMachine", "attachments": ["link.pem"]}]
    }
    with pytest.raises(CapabilityError, match="symlink"):
        provider._apply_resource_attachments([])

    provider._manifest_source = {
        "resources": [{"uid_ref": "r1", "type": "pamMachine", "attachments": ["../outside.pem"]}]
    }
    with pytest.raises(CapabilityError, match="escapes"):
        provider._apply_resource_attachments([])

    provider._manifest_source = {
        "resources": [{"uid_ref": "r1", "type": "pamMachine", "attachments": ["cwd_only.pem"]}]
    }
    with pytest.raises(CapabilityError, match="file missing"):
        provider._apply_resource_attachments([])

    # 3) Valid regular file inside manifest_dir with owned canonical UID succeeds.
    provider._manifest_source = {
        "resources": [{"uid_ref": "r1", "type": "pamMachine", "attachments": ["cert.pem"]}]
    }
    att_out = provider._apply_resource_attachments([])
    assert len(att_out) == 1
    assert len(cmds) == 1
    assert cmds[0][0] == "upload-attachment"
    assert cmds[0][1].startswith("--file=")
    assert cmds[0][2:] == ["--", UID_REC]
    staged_att = Path(cmds[0][1].removeprefix("--file="))
    assert staged_att.name == "cert.pem"
    assert staged_att != good_file.resolve()
    assert not staged_att.exists()
    assert staged_bytes == [b"CERTDATA"]

    # 4) apply_rotation_scripts refuses non-canonical script_uid and unowned pamUser.
    cmds.clear()
    provider._manifest_source = {
        "resources": [
            {
                "type": "pamMachine",
                "users": [
                    {
                        "type": "pamUser",
                        "uid_ref": "u1",
                        "title": "dbadmin",
                        "rotation_scripts": [{"script_uid": "not-canonical"}],
                    }
                ],
            }
        ]
    }
    with pytest.raises(CapabilityError, match="canonical 22-character"):
        provider._apply_rotation_scripts(
            [
                LiveRecord(
                    keeper_uid=UID_REC,
                    title="dbadmin",
                    resource_type="pamUser",
                    marker={"uid_ref": "u1"},
                    owned=True,
                )
            ]
        )

    provider._manifest_source["resources"][0]["users"][0]["rotation_scripts"] = [
        {"script_uid": UID_SCRIPT}
    ]
    with pytest.raises(CapabilityError, match="PAMScriptAddCommand"):
        provider._apply_rotation_scripts(
            [
                LiveRecord(
                    keeper_uid=UID_REC,
                    title="dbadmin",
                    resource_type="pamUser",
                    marker={"uid_ref": "u1"},
                    owned=True,
                )
            ]
        )
    assert cmds == []


# ---------------------------------------------------------------------------
# 3. Part 2 #3: SaaS rotation do_all removal, canonical owner, stdout + readback
# ---------------------------------------------------------------------------


def test_c3_saas_rotation_refuses_do_all_title_fallback_and_silent_failures(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Missing config_uid on UPDATE must fail closed instead of setting do_all=True.
    bad_upd = Change(
        ChangeKind.UPDATE,
        "rot.1",
        "saas_rotation_config",
        "Okta",
        after={"gateway": "GW1"},
    )
    with pytest.raises(CapabilityError, match="canonical 22-character"):
        _saas_update_kwargs(bad_upd)

    good_upd = Change(
        ChangeKind.UPDATE,
        "rot.1",
        "saas_rotation_config",
        "Okta",
        keeper_uid=UID_CFG,
        after={"gateway": "GW1"},
    )
    upd_kw = _saas_update_kwargs(good_upd)
    assert "do_all" not in upd_kw
    assert upd_kw["config_uid"] == UID_CFG

    # REMOVE never falls back to change.title or uid_ref.
    bad_rem = Change(
        ChangeKind.DELETE,
        "binding.okta",
        "saas_rotation_binding",
        "Human Title",
        before={},
    )
    with pytest.raises(CapabilityError, match="canonical 22-character"):
        _saas_remove_kwargs(bad_rem)

    # Silent stdout failure in PAMActionSaasSetCommand raises CapabilityError.
    params = _owned_params(UID_REC, UID_CFG)
    provider = _provider_with_params(monkeypatch, params)

    class SilentFailSetCmd:
        def execute(self, _p: Any, **_kw: Any) -> None:
            print("The SaaS configuration record does not exists.")

    fake_set_mod = ModuleType("keepercommander.commands.pam_saas.set")
    fake_set_mod.PAMActionSaasSetCommand = SilentFailSetCmd  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.pam_saas.set", fake_set_mod)

    set_plan = Plan(
        "saas",
        [
            Change(
                ChangeKind.CREATE,
                "bind.1",
                "saas_rotation_binding",
                "bind.1",
                after={"user_uid": UID_REC, "config_record_uid": UID_CFG},
            )
        ],
        ["bind.1"],
    )
    with pytest.raises(CapabilityError, match="does not exists"):
        apply_saas_rotation_plan(provider, set_plan)

    # Postcondition readback failure raises CapabilityError even when stdout looks clean.
    class NoopSetCmd:
        def execute(self, _p: Any, **_kw: Any) -> None:
            return None

    fake_set_mod.PAMActionSaasSetCommand = NoopSetCmd  # type: ignore[attr-defined]
    params._km_saas_acl_reader = lambda _u, _r: []
    with pytest.raises(CapabilityError, match="postcondition readback failed"):
        apply_saas_rotation_plan(provider, set_plan)

    params._km_saas_acl_reader = lambda _u, _r: [UID_CFG]
    ok_out = apply_saas_rotation_plan(provider, set_plan)
    assert ok_out[0].action == "create"


# ---------------------------------------------------------------------------
# 4. Part 2 #4: vault_add_login_record folder ownership & _vault_apply shared folder UPDATE
# ---------------------------------------------------------------------------


def test_c4_vault_add_login_record_and_shared_folder_update_enforce_folder_ownership(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("keepercommander.api.sync_down", lambda _p: None)
    acct_bytes = b"acct0123456789ab"
    acct_uid = base64.urlsafe_b64encode(acct_bytes).decode("ascii").rstrip("=")

    # Foreign shared folder in folder_cache is rejected by vault_add_login_record.
    foreign_params = SimpleNamespace(
        account_uid_bytes=acct_bytes,
        root_folder=SimpleNamespace(type="/", uid="", subfolders=[UID_SF]),
        folder_cache={
            UID_SF: SimpleNamespace(uid=UID_SF, type="shared_folder", parent_uid="", subfolders=[])
        },
        shared_folder_cache={
            UID_SF: {"shared_folder_uid": UID_SF, "owner_account_uid": "foreign_acct"}
        },
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_cli_helpers._pam_shared_folder_owner_uids",
        lambda _p, _api=None: {UID_SF: "foreign_acct"},
    )
    provider = _provider_with_params(monkeypatch, foreign_params, folder_uid=UID_SF)

    exec_attempts: list[int] = []

    class FakeRecordAdd:
        def execute(self, _p: Any, **_kw: Any) -> str:
            exec_attempts.append(1)
            raise RuntimeError("network drop mid-write")

    fake_rv3 = ModuleType("keepercommander.commands.recordv3")
    fake_rv3.RecordAddCommand = FakeRecordAdd  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.recordv3", fake_rv3)

    with pytest.raises(CapabilityError, match="native ownership is unverified"):
        provider._vault_add_login_record({"title": "DB Cred"})
    assert exec_attempts == []

    # Owned user_folder runs single-attempt (never replays RecordAddCommand on failure).
    owned_folder_params = SimpleNamespace(
        account_uid_bytes=acct_bytes,
        session_token="synthetic-tok",  # pragma: allowlist secret
        root_folder=SimpleNamespace(type="/", uid="", subfolders=[UID_FOLDER]),
        folder_cache={
            UID_FOLDER: SimpleNamespace(
                uid=UID_FOLDER, type="user_folder", parent_uid="", subfolders=[]
            )
        },
        shared_folder_cache={},
    )
    refresh_calls = 0

    def retrying_refresh(fn: Any) -> Any:
        nonlocal refresh_calls
        refresh_calls += 1
        return fn()

    provider_owned = _provider_with_params(monkeypatch, owned_folder_params, folder_uid=UID_FOLDER)
    monkeypatch.setattr(provider_owned, "_with_keeper_session_refresh", retrying_refresh)
    with pytest.raises(CapabilityError, match="network drop mid-write"):
        provider_owned._vault_add_login_record({"title": "DB Cred"})
    assert exec_attempts == [1]
    assert refresh_calls == 1

    # _vault_apply.py: shared_folder UPDATE without _pilot_session still enforces ownership.
    provider_sf = _provider_with_params(monkeypatch, foreign_params, folder_uid=UID_FOLDER)
    sf_mutations: list[str] = []
    monkeypatch.setattr(
        provider_sf,
        "_vault_apply_shared_folder_membership_update",
        lambda *_a, **_k: sf_mutations.append("members") or {},
    )
    monkeypatch.setattr(provider_sf, "_run_cmd", lambda argv: sf_mutations.append(argv[0]) or "")
    sf_plan = Plan(
        "vault-sf",
        [
            Change(
                ChangeKind.UPDATE,
                "sf.1",
                _VAULT_SHARED_FOLDER_RESOURCE_TYPE,
                "Foreign SF",
                keeper_uid=UID_SF,
                before={"members": []},
                after={"title": "Hijacked Title", "members": []},
            )
        ],
        ["sf.1"],
    )
    with pytest.raises(CapabilityError, match="native ownership is unverified"):
        provider_sf._apply_vault_plan(sf_plan, dry_run=False)
    assert sf_mutations == []

    # When owned by acct_uid, shared_folder UPDATE proceeds cleanly.
    foreign_params.shared_folder_cache[UID_SF]["owner_account_uid"] = acct_uid
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_cli_helpers._pam_shared_folder_owner_uids",
        lambda _p, _api=None: {UID_SF: acct_uid},
    )
    ok_sf = provider_sf._apply_vault_plan(sf_plan, dry_run=False)
    assert ok_sf[0].action == "update"


# ---------------------------------------------------------------------------
# 5. Part 2 #5: _sharing_apply.py canonical owned record_uid & revoke fail-closed
# ---------------------------------------------------------------------------


def test_c5_sharing_record_share_requires_owned_uid_and_revoke_refuses_missing_fields(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("keepercommander.api.sync_down", lambda _p: None)
    unowned_params = SimpleNamespace(
        record_cache={UID_REC: {"record_uid": UID_REC}},
        record_owner_cache={UID_REC: SimpleNamespace(owner=False)},
    )
    provider = _provider_with_params(monkeypatch, unowned_params)
    cmds: list[list[str]] = []
    sidecar_deletes: list[str] = []
    monkeypatch.setattr(provider, "_run_cmd", lambda argv: cmds.append(list(argv)) or "")
    monkeypatch.setattr(provider, "_sharing_resolve_record_ref", lambda _ref: UID_REC)
    monkeypatch.setattr(
        provider,
        "_sharing_delete_sidecar",
        lambda uid_ref, _rt: sidecar_deletes.append(str(uid_ref)),
    )
    monkeypatch.setattr(provider, "_sharing_sidecar_for", lambda *_a: None)
    monkeypatch.setattr(provider, "_discover_sharing_sidecars", lambda: [])

    # Grant on unowned record_uid fails closed before share-record runs.
    handler = provider._sharing_handler()
    with pytest.raises(CapabilityError, match="native ownership is unverified"):
        handler._sharing_apply_record_share(
            {"record_uid_ref": "keeper-vault:records:r1", "user_email": "bob@example.com"},
            change=Change(ChangeKind.CREATE, "rs.1", "sharing_record_share", "rs.1"),
        )
    assert cmds == []

    # Revoke with missing record_uid or user_email raises CapabilityError and preserves sidecar.
    del_change = Change(
        ChangeKind.DELETE,
        "rs.missing",
        "sharing_record_share",
        "rs.missing",
        before={"user_email": "bob@example.com"},
    )
    with pytest.raises(CapabilityError, match="missing record_uid or user_email"):
        handler._sharing_apply_delete(del_change)
    assert sidecar_deletes == []
    assert cmds == []


# ---------------------------------------------------------------------------
# 6. Part 2 #6: workflow, bridges, and JIT canonical owned UIDs + approver UPDATE + JIT error raise
# ---------------------------------------------------------------------------


def test_c6_workflow_bridges_and_jit_fail_closed_and_reconcile_approvers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = _owned_params(UID_REC, UID_CFG)
    provider = _provider_with_params(monkeypatch, params)
    wf_calls: list[tuple[str, dict[str, Any]]] = []

    class FakeWf:
        def __init__(self, tag: str) -> None:
            self._tag = tag

        def execute(self, _p: Any, **kw: Any) -> None:
            wf_calls.append((self._tag, dict(kw)))

    fake_wf = ModuleType("keepercommander.commands.workflow.config_commands")
    fake_wf.WorkflowCreateCommand = lambda: FakeWf("create")  # type: ignore[attr-defined]
    fake_wf.WorkflowUpdateCommand = lambda: FakeWf("update")  # type: ignore[attr-defined]
    fake_wf.WorkflowDeleteCommand = lambda: FakeWf("delete")  # type: ignore[attr-defined]
    fake_wf.WorkflowAddApproversCommand = lambda: FakeWf("add_approver")  # type: ignore[attr-defined]
    fake_wf.WorkflowDeleteApproversCommand = lambda: FakeWf("del_approver")  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.workflow.config_commands", fake_wf)

    # All 5 bridges fail closed on empty rec_uid (never silent success).
    for fn, rtype in (
        (apply_ai_policy_plan, "ai_policy"),
        (apply_cloud_jit_plan, "cloud_jit_grant"),
        (apply_itsm_gate_plan, "itsm_gate"),
        (apply_slack_gate_plan, "slack_gate"),
        (apply_db_access_plan, "db_access_policy"),
    ):
        empty_plan = Plan("b", [Change(ChangeKind.CREATE, "x", rtype, "x", after={})], ["x"])
        with pytest.raises(CapabilityError):
            fn(provider, empty_plan, dry_run=False)

    # Unowned record_uid is refused on workflow_gate and connection_profile.
    wf_plan = build_plan(
        "wf",
        [
            Change(
                ChangeKind.CREATE,
                "wf.1",
                "workflow_gate",
                "wf.1",
                after={"trigger": {"record_uid": UID_REC_2}, "steps": []},
            )
        ],
        ["wf.1"],
    )
    with pytest.raises(CapabilityError, match="record_owner_cache"):
        apply_workflow_gate_plan(provider, wf_plan, dry_run=False)

    conn_plan = build_plan(
        "cp",
        [
            Change(
                ChangeKind.CREATE,
                "cp.1",
                "pam_connection_profile",
                "cp.1",
                after={"record_uid": UID_REC_2, "connections_enabled": True},
            )
        ],
        ["cp.1"],
    )
    with pytest.raises(CapabilityError, match="record_owner_cache"):
        apply_connection_profile_m_plan(provider, conn_plan, dry_run=False)

    # ITSM gate UPDATE reconciles approvers in safe order (add -> update -> remove),
    # and refuses UPDATE when prior approver state is absent.
    no_prior_plan = Plan(
        "itsm",
        [
            Change(
                ChangeKind.UPDATE,
                "g.1",
                "itsm_gate",
                "g.1",
                keeper_uid=UID_REC,
                before={"record_uid": UID_REC},
                after={"record_uid": UID_REC, "approvers": ["new@example.com"]},
            )
        ],
        ["g.1"],
    )
    with pytest.raises(CapabilityError, match="prior approver state"):
        apply_itsm_gate_plan(provider, no_prior_plan, dry_run=False)

    reconcile_plan = Plan(
        "itsm",
        [
            Change(
                ChangeKind.UPDATE,
                "g.1",
                "itsm_gate",
                "g.1",
                keeper_uid=UID_REC,
                before={"record_uid": UID_REC, "approvers": ["old@example.com"]},
                after={"record_uid": UID_REC, "approvers": ["new@example.com"]},
            )
        ],
        ["g.1"],
    )
    apply_itsm_gate_plan(provider, reconcile_plan, dry_run=False)
    assert [tag for tag, _ in wf_calls] == ["add_approver", "update", "del_approver"]

    # JIT DAG settings raises redacted CapabilityError instead of swallowing exceptions.
    canary = "super-secret-token-value-123456"  # pragma: allowlist secret
    fake_pam_imp = ModuleType("keepercommander.commands.pam_import")
    fake_ai = ModuleType("keepercommander.commands.pam_import.keeper_ai_settings")

    def boom_set(*_a: Any, **_k: Any) -> None:
        raise RuntimeError(f"DAG write failed token={canary}")

    def boom_rem(*_a: Any, **_k: Any) -> None:
        raise RuntimeError(f"DAG remove failed token={canary}")

    fake_ai.set_resource_jit_settings = boom_set  # type: ignore[attr-defined]
    fake_ai.remove_resource_jit_settings = boom_rem  # type: ignore[attr-defined]
    fake_pam_imp.keeper_ai_settings = fake_ai  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.pam_import", fake_pam_imp)
    monkeypatch.setitem(
        sys.modules, "keepercommander.commands.pam_import.keeper_ai_settings", fake_ai
    )

    outcomes: list[ApplyOutcome] = []
    with pytest.raises(CapabilityError, match="DAG settings write failed") as exc_set:
        apply_jit_dag_settings(
            provider,
            Change(
                ChangeKind.CREATE,
                "jit.1",
                "jit_access",
                "jit.1",
                after={
                    "record_uid": UID_REC,
                    "pam_config_uid": UID_CFG,
                    "password": canary,
                    "jit_settings": {"autoApprove": False},
                },
            ),
            False,
            outcomes,
        )
    assert canary not in str(exc_set.value)
    assert outcomes == []

    with pytest.raises(CapabilityError, match="DAG settings removal failed") as exc_rem:
        remove_jit_dag_settings(
            provider,
            Change(
                ChangeKind.DELETE,
                "jit.1",
                "jit_access",
                "jit.1",
                before={
                    "record_uid": UID_REC,
                    "pam_config_uid": UID_CFG,
                    "password": canary,
                    "jit_settings": {"autoApprove": False},
                },
            ),
            False,
            outcomes,
        )
    assert canary not in str(exc_rem.value)


# ---------------------------------------------------------------------------
# 7. Part 2 #7: workflow_epm_epm.py marker proof, allow_delete, direct delete, approval DELETE
# ---------------------------------------------------------------------------


def test_c7_epm_refuses_name_adoption_orphan_delete_silent_status_and_approval_delete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1) Unmarked policy/watchlist is NOT adopted by name during discovery.
    assert (
        _epm_policy_uid_ref(
            {"policy_uid": UID_POL, "policy_name": "AllowAdmin"},
            {"AllowAdmin": "pol.allow"},
            manifest_name="corp-epm",
        )
        == UID_POL
    )
    marked_row = {
        "policy_uid": UID_POL,
        "policy_name": "AllowAdmin",
        "marker": {"manager": "keeper-manifest", "manifest": "corp-epm", "uid_ref": "pol.allow"},
    }
    assert (
        _epm_policy_uid_ref(marked_row, {"AllowAdmin": "pol.allow"}, manifest_name="corp-epm")
        == "pol.allow"
    )

    params = SimpleNamespace(
        enterprise={"nodes": []}, session_token="epm-tok"
    )  # pragma: allowlist secret
    provider = _provider_with_params(monkeypatch, params)
    provider._manifest_source = {"name": "corp-epm"}

    removed_policies: list[list[str]] = []
    policy_status_ok = True

    class FakePlugin:
        class _Collections:
            @staticmethod
            def get_all_entities() -> list[Any]:
                return [
                    SimpleNamespace(
                        collection_uid=UID_COLL,
                        collection_type=102,
                        collection_data={"Name": "dev-bins", "Entries": '["/bin/ls"]'},
                    )
                ]

            @staticmethod
            def get_entity(uid: str) -> Any:
                return None

        class _Policies:
            @staticmethod
            def get_entity(uid: str) -> Any:
                if uid == UID_POL:
                    return SimpleNamespace(
                        policy_uid=UID_POL,
                        data={
                            "PolicyName": "AllowAdmin",
                            _EPM_MARKER_KEY: {
                                "manager": "keeper-manifest",
                                "manifest": "corp-epm",
                                "uid_ref": "pol.allow",
                            },
                        },
                        admin_data=None,
                    )
                if uid == UID_REC_2:
                    return SimpleNamespace(
                        policy_uid=UID_REC_2,
                        data={"PolicyName": "Unmanaged"},
                        admin_data=None,
                    )
                return None

        collections = _Collections()
        policies = _Policies()

        @staticmethod
        def sync_down() -> None:
            return None

        @staticmethod
        def modify_policies(*, remove_policies: list[str] | None = None, **_kw: Any) -> Any:
            removed_policies.append(list(remove_policies or []))
            return SimpleNamespace(
                remove=[
                    SimpleNamespace(
                        entity_uid=(remove_policies or [""])[0],
                        success=policy_status_ok,
                        message="denied by server" if not policy_status_ok else "",
                    )
                ]
            )

    kc_pedm = ModuleType("keepercommander.pedm")
    kc_admin = ModuleType("keepercommander.pedm.admin_plugin")
    kc_admin.get_pedm_plugin = lambda _p: FakePlugin()  # type: ignore[attr-defined]
    kc_pedm.admin_plugin = kc_admin  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.pedm", kc_pedm)
    monkeypatch.setitem(sys.modules, "keepercommander.pedm.admin_plugin", kc_admin)

    wl_rows = _epm_discover_watchlists(
        params,
        {"name": "corp-epm", "watchlists": [{"uid_ref": "wl.dev", "name": "dev-bins"}]},
    )
    assert wl_rows[0]["uid_ref"] == UID_COLL  # NOT adopted as "wl.dev" without marker!

    # 2) DELETE without allow_delete=True is refused.
    del_pol_change = Change(
        ChangeKind.DELETE,
        "pol.allow",
        "epm_policy",
        "AllowAdmin",
        keeper_uid=UID_POL,
        before={"name": "AllowAdmin"},
    )
    with pytest.raises(CapabilityError, match="--allow-delete"):
        apply_epm_policy_plan(provider, Plan("corp-epm", [del_pol_change], ["pol.allow"]))

    # 3) @orphan_resource and unmarked policy UID are refused even with allow_delete=True.
    orphan_plan = Plan(
        "corp-epm",
        [
            Change(
                ChangeKind.DELETE,
                "wl.orphan",
                "epm_watchlist",
                "@orphan_resource",
                keeper_uid="@orphan_resource",
                before={"name": "@orphan_resource"},
            )
        ],
        ["wl.orphan"],
        allow_delete=True,
    )
    with pytest.raises(CapabilityError, match="canonical 22-character"):
        apply_epm_policy_plan(provider, orphan_plan)

    unmarked_plan = Plan(
        "corp-epm",
        [
            Change(
                ChangeKind.DELETE,
                "pol.unmanaged",
                "epm_policy",
                "Unmanaged",
                keeper_uid=UID_REC_2,
                before={"name": "Unmanaged"},
            )
        ],
        ["pol.unmanaged"],
        allow_delete=True,
    )
    with pytest.raises(CapabilityError, match=_EPM_MARKER_KEY):
        apply_epm_policy_plan(provider, unmarked_plan)

    # 4) Failed status in modify_policies(remove_policies=...) is NEVER swallowed!
    policy_status_ok = False
    allow_del_plan = Plan("corp-epm", [del_pol_change], ["pol.allow"], allow_delete=True)
    with pytest.raises(CapabilityError, match="denied by server"):
        apply_epm_policy_plan(provider, allow_del_plan)

    policy_status_ok = True
    del_out = apply_epm_policy_plan(provider, allow_del_plan)
    assert del_out[0].action == "delete"
    assert removed_policies[-1] == [UID_POL]

    # 5) epm_approval DELETE with approve_uids in before/after is forbidden.
    appr_del_plan = Plan(
        "corp-epm",
        [
            Change(
                ChangeKind.DELETE,
                "appr.1",
                "epm_approval",
                "appr.1",
                before={"approve_uids": [UID_REQ]},
            )
        ],
        ["appr.1"],
        allow_delete=True,
    )
    with pytest.raises(CapabilityError, match="approve_uids"):
        apply_epm_policy_plan(provider, appr_del_plan)


# ---------------------------------------------------------------------------
# 8. Part 2 #8: USS canonical network_uid (never title), ownership, allow_delete, gateway-down
# ---------------------------------------------------------------------------


def test_c8_uss_ignores_title_requires_owner_and_allow_delete_and_fails_on_gateway_down(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # _uss_add_kwargs uses keeper_uid/network_uid_ref, NEVER human-readable change.title.
    c = Change(
        ChangeKind.CREATE,
        "uss.aws",
        "secrets_sync_config",
        "Human Readable Foreign Title",
        keeper_uid=UID_REC,
        after={"network_uid_ref": f"keeper-vault:records:{UID_REC}", "run_after_apply": True},
    )
    assert _uss_add_kwargs(c)["network"] == UID_REC

    # Title-only change without canonical UID fails closed.
    bad_c = Change(
        ChangeKind.CREATE,
        "uss.bad",
        "secrets_sync_config",
        "Human Title",
        after={"network_uid_ref": "pam.aws.prod"},
    )
    with pytest.raises(CapabilityError, match="canonical 22-character"):
        _uss_add_kwargs(bad_c)

    params = _owned_params(UID_REC)
    provider = _provider_with_params(monkeypatch, params)

    class FakeUssAdd:
        def execute(self, _p: Any, **_kw: Any) -> None:
            return None

    class FakeUssRemove:
        def execute(self, _p: Any, **_kw: Any) -> None:
            return None

    class GatewayDownRun:
        def execute(self, _p: Any, **_kw: Any) -> None:
            print('\x1b[93mThe Gateway "GW_UID" is down.\x1b[0m')

    fake_uss = ModuleType("keepercommander.commands.universalsecretsync")
    fake_uss.PAMUniversalSyncConfigAddCommand = FakeUssAdd  # type: ignore[attr-defined]
    fake_uss.PAMUniversalSyncConfigRemoveCommand = FakeUssRemove  # type: ignore[attr-defined]
    fake_uss.PAMUniversalSyncRunCommand = GatewayDownRun  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.universalsecretsync", fake_uss)

    # Unowned network_uid is refused.
    unowned_plan = Plan(
        "uss",
        [
            Change(
                ChangeKind.CREATE,
                "uss.foreign",
                "secrets_sync_config",
                "foreign",
                keeper_uid=UID_REC_2,
                after={"network_uid": UID_REC_2},
            )
        ],
        ["uss.foreign"],
    )
    with pytest.raises(CapabilityError, match="record_owner_cache"):
        apply_secrets_sync_plan(provider, unowned_plan)

    # DELETE without allow_delete=True is refused.
    del_plan = Plan(
        "uss",
        [
            Change(
                ChangeKind.DELETE,
                "uss.del",
                "secrets_sync_config",
                "del",
                keeper_uid=UID_REC,
                before={"network_uid": UID_REC},
            )
        ],
        ["uss.del"],
        allow_delete=False,
    )
    with pytest.raises(CapabilityError, match="--allow-delete"):
        apply_secrets_sync_plan(provider, del_plan)

    # Gateway-down warning printed to stdout by PAMUniversalSyncRunCommand raises CapabilityError.
    run_plan = Plan("uss", [c], ["uss.aws"])
    with pytest.raises(CapabilityError, match="is down"):
        apply_secrets_sync_plan(provider, run_plan)
