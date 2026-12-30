"""Regression tests for all 2026-11-22 live MSP dogfood rerun regressions:

- TF-NEW-01: keeper_pam_environment isolates `when = destroy` and keeps 0-drift plans clean.
- PY-NEW-01: report role-report reuses in-process Commander report session (no 60s subprocess timeout).
- PY-NEW-02: keeper-enterprise.v1 enterprise_role discovers & applies managed_node_uid_refs,
  cascade_node_management, privileges, and enforcements cleanly and refuses false `verified`.
- MSP-07 (PY half): examples/06-msp-target-admin-bootstrap/bootstrap.py implements all
  LoginUi abstract methods and handles null server (os-keychain://) configs.
"""

from __future__ import annotations

import importlib.util
import json
import os
import stat
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from keeper_manifest.cli._report import role_report
from keeper_manifest.cli._report import runner as keeper_runner
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.enterprise.enterprise_diff import compute_enterprise_diff
from keeper_manifest.core.domains.enterprise.models_enterprise import load_enterprise_manifest
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers._commander.enterprise import (
    _enterprise_role_managed_nodes_and_privileges_from_params,
)
from keeper_manifest.providers._commander_handlers._enterprise_helpers import _EnterpriseApplyCtx
from keeper_manifest.providers._commander_handlers.enterprise import EnterpriseHandler
from keeper_manifest.providers.commander_cli import CommanderCliProvider

_REPO_ROOT = Path(__file__).resolve().parents[2]
_TF_MOD_DIR = _REPO_ROOT / "integrations/terraform/modules/keeper_pam_environment"
_MAIN_TF = _TF_MOD_DIR / "main.tf"
_BRIDGE_PY = _TF_MOD_DIR / "scripts/keeper_manifest_tf_bridge.py"
_BOOTSTRAP_PY = _REPO_ROOT / "examples/06-msp-target-admin-bootstrap/bootstrap.py"


def _make_enterprise_handler() -> EnterpriseHandler:
    return EnterpriseHandler(
        get_keeper_params=lambda: SimpleNamespace(enterprise={}, record_cache={}),
        with_keeper_session_refresh=lambda fn: fn(),
        with_mc_context=lambda _mc, fn: fn(SimpleNamespace(enterprise={}, record_cache={})),
        apply_enterprise_plan_inner=lambda *a, **kw: [],
        apply_role_enforcements=lambda *a, **kw: None,
        ensure_keepercommander_version_for_apply=lambda: None,
    )


# ── TF-NEW-01 ────────────────────────────────────────────────────────────────


def test_tf_new_01_main_tf_isolates_destroy_hook_and_stabilizes_plan_digest() -> None:
    hcl = _MAIN_TF.read_text(encoding="utf-8")
    apply_idx = hcl.index('resource "null_resource" "keeper_manifest_apply"')
    destroy_idx = hcl.index('resource "null_resource" "keeper_manifest_destroy_hook"')
    apply_block = "\n".join(
        line
        for line in hcl[apply_idx:destroy_idx].splitlines()
        if not line.lstrip().startswith("#")
    )
    destroy_block = hcl[destroy_idx:]

    assert "when = destroy" not in apply_block
    assert "when = destroy" in destroy_block
    assert "ignore_changes = [triggers]" in destroy_block
    assert 'variable "reapply_on_drift"' in hcl
    assert 'variable "drift_remediation_nonce"' in hcl
    assert "var.reapply_on_drift" in apply_block
    assert ': "stable"' in apply_block


def test_tf_new_01_bridge_rejects_mismatched_destroy_manifest_name(tmp_path: Path) -> None:
    bin_dir = tmp_path / "km-bin"
    bin_dir.mkdir()
    stub_py = bin_dir / ("keeper-manifest.py" if os.name == "nt" else "keeper-manifest")
    stub_py.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "print(json.dumps({'manifest_name': 'km-coexist', 'summary': {'create': 0, 'update': 0, 'delete': 0, 'conflict': 0, 'noop': 1, 'skip': 0}}))\n"
        "sys.exit(0)\n",
        encoding="utf-8",
    )
    if os.name == "nt":
        stub = bin_dir / "keeper-manifest.cmd"
        stub.write_text(f'@"{sys.executable}" "{stub_py}" %*\r\n', encoding="utf-8")
    else:
        stub = stub_py
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR)

    bad_destroy = tmp_path / "teardown.yaml"
    bad_destroy.write_text("schema: keeper-vault.v1\nrecords: []\n", encoding="utf-8")

    good_destroy = tmp_path / "teardown_named.yaml"
    good_destroy.write_text(
        "schema: keeper-vault.v1\nname: km-coexist\nrecords: []\n", encoding="utf-8"
    )

    def _run_bridge_with_stub(destroy_path: Path) -> tuple[int, str, str]:
        import io

        spec = importlib.util.spec_from_file_location("km_tf_bridge_test", _BRIDGE_PY)
        assert spec is not None and spec.loader is not None
        bridge_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(bridge_mod)
        bridge_mod._resolve_safe_km_bin = lambda _b: str(stub)  # type: ignore[attr-defined]
        payload = json.dumps(
            {
                "manifest_path": str(tmp_path / "km-coexist.yaml"),
                "keeper_manifest_bin": stub.name,
                "destroy_behavior": "apply_destroy_manifest",
                "destroy_manifest_path": str(destroy_path),
            }
        )
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        old_stdin, old_stdout, old_stderr = sys.stdin, sys.stdout, sys.stderr
        rc = 0
        try:
            sys.stdin = io.StringIO(payload)
            sys.stdout = stdout_buf
            sys.stderr = stderr_buf
            try:
                bridge_mod.main()
            except SystemExit as exc:
                rc = int(exc.code) if isinstance(exc.code, int) else 1
        finally:
            sys.stdin, sys.stdout, sys.stderr = old_stdin, old_stdout, old_stderr
        return rc, stdout_buf.getvalue(), stderr_buf.getvalue()

    bad_rc, bad_out, bad_err = _run_bridge_with_stub(bad_destroy)
    assert bad_rc == 1
    assert "does not match" in bad_err
    assert "does not match" in json.loads(bad_out)["json_parse_error"]

    good_rc, good_out, good_err = _run_bridge_with_stub(good_destroy)
    assert good_rc == 0, good_err
    assert json.loads(good_out)["manifest_name"] == "km-coexist"


# ── PY-NEW-01 ────────────────────────────────────────────────────────────────


def test_py_new_01_role_report_opens_in_process_report_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    session_opened: list[dict[str, Any]] = []
    batch_calls: list[list[str]] = []

    class _FakeSession:
        def __enter__(self) -> Any:
            session_opened.append({"entered": True})
            return SimpleNamespace()

        def __exit__(self, *_exc: object) -> None:
            session_opened.append({"exited": True})

    def fake_open_session(**kwargs: Any) -> Any:
        session_opened.append(dict(kwargs))
        return _FakeSession()

    responses = [
        json.dumps([{"role_id": 101, "name": "Ops", "node": "Root"}]),
        json.dumps(
            {
                "role_id": 101,
                "name": "Ops",
                "node_id": 1,
                "node_name": "Root",
                "default_role": False,
                "enforcements": {"require_two_factor": True},
                "users": [],
                "teams": [],
                "managed_nodes": [],
            }
        ),
    ]

    def fake_run_keeper_batch(argv: list[str], **_kwargs: Any) -> str:
        batch_calls.append(list(argv))
        return responses.pop(0)

    monkeypatch.setattr(keeper_runner, "open_in_process_report_session", fake_open_session)
    monkeypatch.setattr(keeper_runner, "run_keeper_batch", fake_run_keeper_batch)

    payload = role_report.run_role_report(
        quiet=False,
        sanitize_uids=False,
        config_file="/tmp/fake.json",
    )
    assert payload["command"] == "role-report"
    assert len(payload["rows"]) == 1
    assert payload["rows"][0]["role_id"] == 101
    assert any(item.get("entered") for item in session_opened)
    assert any(item.get("exited") for item in session_opened)
    assert len(batch_calls) == 2


# ── PY-NEW-02 ────────────────────────────────────────────────────────────────


def test_py_new_02_discover_enterprise_hydrates_role_managed_nodes_and_privileges_zero_drift() -> (
    None
):
    params = SimpleNamespace(
        enterprise={
            "managed_nodes": [
                {"role_id": 2001, "managed_node_id": 1002, "cascade_node_management": True},
            ],
            "role_privileges": [
                {"role_id": 2001, "managed_node_id": 1002, "privilege": "run_reports"},
                {"role_id": 2001, "managed_node_id": 1002, "privilege": "manage_users"},
                {"role_id": 2001, "managed_node_id": 1002, "privilege": "manage_teams"},
            ],
            "role_enforcements": [
                {
                    "role_id": 2001,
                    "enforcements": {
                        "require_two_factor": "true",
                        "master_password_minimum_length": "14",
                    },
                }
            ],
        },
        record_cache={},
    )

    attrs = _enterprise_role_managed_nodes_and_privileges_from_params(params)
    assert attrs["2001"] == {
        "managed_node_uid_refs": ["keeper-enterprise:nodes:node.1002"],
        "cascade_node_management": True,
        "privileges": ["manage_teams", "manage_users", "run_reports"],
    }

    prov = CommanderCliProvider()
    prov._get_keeper_params = lambda: params  # type: ignore[method-assign]
    prov._run_enterprise_info_cmd = lambda args, **_kw: json.dumps(  # type: ignore[method-assign]
        [
            {"node_id": 1001, "name": "Root"},
            {"node_id": 1002, "name": "Engineering", "parent_id": 1001, "parent_node": "Root"},
        ]
        if "-n" in args
        else []
        if "-u" in args or "-t" in args
        else [
            {
                "role_id": 2001,
                "name": "Platform Admin",
                "node": "Engineering",
                "visible_below": False,
                "default_role": False,
                "admin": True,
            }
        ]
    )

    live = prov.discover_enterprise()
    from keeper_manifest.core.metadata import encode_marker

    for blk, rt in (("nodes", "enterprise_node"), ("roles", "enterprise_role")):
        for row in live.get(blk) or []:
            row["marker"] = encode_marker(
                uid_ref=str(row["uid_ref"]),
                manifest="keeper-enterprise",
                resource_type=rt,
            )
    manifest = load_enterprise_manifest(
        {
            "schema": "keeper-enterprise.v1",
            "nodes": [
                {"uid_ref": "node.root", "name": "Root", "external": True},
                {
                    "uid_ref": "node.eng",
                    "name": "Engineering",
                    "parent_uid_ref": "keeper-enterprise:nodes:node.root",
                },
            ],
            "roles": [
                {
                    "uid_ref": "role.platform-admin",
                    "name": "Platform Admin",
                    "node_uid_ref": "keeper-enterprise:nodes:node.eng",
                    "managed_node_uid_refs": ["keeper-enterprise:nodes:node.eng"],
                    "cascade_node_management": True,
                    "privileges": ["manage_teams", "manage_users", "run_reports"],
                    "enforcements": {
                        "require_two_factor": True,
                        "master_password_minimum_length": 14,
                    },
                }
            ],
        }
    )
    changes = compute_enterprise_diff(manifest, live)
    role_change = next(c for c in changes if c.uid_ref == "role.platform-admin")
    assert role_change.kind is ChangeKind.NOOP, f"expected NOOP, got {role_change}"


def test_py_new_02_apply_role_dispatches_managed_nodes_privileges_and_checks_postcondition(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    executed: list[dict[str, Any]] = []
    enterprise_state: dict[str, Any] = {
        "nodes": [{"node_id": 1002, "data": {"displayname": "Engineering"}}],
        "roles": [],
        "role_users": [],
        "role_teams": [],
        "managed_nodes": [],
        "role_privileges": [],
        "role_enforcements": [],
    }

    class _FakeRoleCmd:
        def execute(self, params: Any, **kwargs: Any) -> None:
            executed.append(dict(kwargs))
            if kwargs.get("add") is True:
                role_arg = kwargs.get("role")
                role_display = (
                    role_arg[0]
                    if isinstance(role_arg, list) and role_arg
                    else (role_arg or "Platform Admin")
                )
                enterprise_state["roles"].append(
                    {"role_id": 5001, "node_id": 1002, "data": {"displayname": str(role_display)}}
                )
            if kwargs.get("add_admin"):
                enterprise_state["managed_nodes"].append(
                    {
                        "role_id": 5001,
                        "managed_node_id": 1002,
                        "cascade_node_management": kwargs.get("cascade") == "on",
                    }
                )
            if kwargs.get("add_privilege"):
                for priv in kwargs["add_privilege"]:
                    enterprise_state["role_privileges"].append(
                        {"role_id": 5001, "managed_node_id": 1002, "privilege": priv}
                    )
            if kwargs.get("enforcements"):
                # Simulate Commander accepting valid enforcement and silently skipping unknown key.
                applied: dict[str, Any] = {}
                for item in kwargs["enforcements"]:
                    k, _, v = item.partition(":")
                    if k == "require_two_factor":
                        applied[k] = v
                enterprise_state["role_enforcements"] = [{"role_id": 5001, "enforcements": applied}]

    monkeypatch.setattr("keepercommander.api.query_enterprise", lambda _p: None)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.enterprise.enterprise_role_command_class",
        lambda: _FakeRoleCmd,
    )
    handler = _make_enterprise_handler()
    manifest = load_enterprise_manifest(
        {
            "schema": "keeper-enterprise.v1",
            "nodes": [{"uid_ref": "node.eng", "name": "Engineering"}],
            "roles": [
                {
                    "uid_ref": "role.platform-admin",
                    "name": "Platform Admin",
                    "node_uid_ref": "keeper-enterprise:nodes:node.eng",
                    "managed_node_uid_refs": ["keeper-enterprise:nodes:node.eng"],
                    "cascade_node_management": True,
                    "privileges": ["manage_teams", "manage_users"],
                    "enforcements": {
                        "require_two_factor": True,
                        "disallow_plaintext_passwords": True,
                    },
                }
            ],
        }
    )
    from keeper_manifest.core.metadata import encode_marker
    from keeper_manifest.providers._commander import enterprise as ent_mod

    params = SimpleNamespace(enterprise=enterprise_state, record_cache={}, record_owner_cache={})
    params.record_cache["SC_1"] = {
        "data_unencrypted": json.dumps(
            {
                "type": "general",
                "title": ent_mod._enterprise_sidecar_title(params, "keeper-enterprise"),
                "notes": json.dumps(
                    {
                        "kind": "km_sidecar_index",
                        "family": "keeper-enterprise.v1",
                        "enterprise_id": ent_mod._enterprise_sidecar_enterprise_id(params),
                        "manifest": "keeper-enterprise",
                        "managed": {
                            "roles": {
                                "5001": {
                                    "uid_ref": "role.platform-admin",
                                    "keeper_uid": "5001",
                                    "marker": encode_marker(
                                        uid_ref="role.platform-admin",
                                        manifest="keeper-enterprise",
                                        resource_type="enterprise_role",
                                    ),
                                }
                            }
                        },
                    }
                ),
            }
        )
    }
    params.record_owner_cache["SC_1"] = SimpleNamespace(owner=True, account="self")
    ctx = _EnterpriseApplyCtx(
        manifest=manifest,
        active_params=lambda: params,
        dry_run=False,
        external_role_uids=set(),
        external_node_uids=set(),
        node_uid_to_name={"node.eng": "Engineering"},
    )
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="role.platform-admin",
        resource_type="enterprise_role",
        title="Platform Admin",
        after={
            "name": "Platform Admin",
            "node_uid_ref": "keeper-enterprise:nodes:node.eng",
            "managed_node_uid_refs": ["keeper-enterprise:nodes:node.eng"],
            "cascade_node_management": True,
            "privileges": ["manage_teams", "manage_users"],
            "enforcements": {
                "require_two_factor": True,
                "disallow_plaintext_passwords": True,
            },
        },
    )

    res = handler._apply_enterprise_role_change(change, ctx, dict(change.after or {}))

    # Dispatched create, add_admin + cascade, add_privilege, and enforcements
    assert any(call.get("add") is True for call in executed)
    assert any(
        call.get("add_admin") == ["1002"] and call.get("cascade") == "on" for call in executed
    )
    assert any(
        call.get("node") == "1002" and call.get("add_privilege") == ["manage_teams", "manage_users"]
        for call in executed
    )
    assert any(call.get("enforcements") for call in executed)

    # Because Commander silently dropped invalid key `disallow_plaintext_passwords`,
    # postcondition MUST NOT falsely report `verified`.
    assert res.verification_state == "mismatch"
    assert "enforcements.disallow_plaintext_passwords" in res.details["unapplied_fields"]

    # When all declared fields materialize, outcome is verified.
    change_valid = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="role.platform-admin",
        resource_type="enterprise_role",
        title="Platform Admin",
        keeper_uid="5001",
        before={"enforcements": {}},
        after={"enforcements": {"require_two_factor": True}},
    )
    res_ok = handler._apply_enterprise_role_change(
        change_valid, ctx, dict(change_valid.after or {})
    )
    assert res_ok.verification_state == "verified"
    assert res_ok.keeper_uid == "5001"


# ── MSP-07 (PY half: bootstrap.py) ──────────────────────────────────────────


def test_msp_07_bootstrap_example_login_ui_implements_all_abstract_methods(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    spec = importlib.util.spec_from_file_location("km_example_bootstrap_06", _BOOTSTRAP_PY)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    captured_ui: list[Any] = []

    class _FakeFlow:
        def __init__(self, login_ui: Any) -> None:
            captured_ui.append(login_ui)

        def login(self, params: Any, new_password_if_reset_required: str) -> None:
            params.password = new_password_if_reset_required

    monkeypatch.setattr(mod.loginv3, "LoginV3Flow", _FakeFlow)
    pwd = mod._rotate_expired_password_if_needed(
        SimpleNamespace(),
        email="admin@example.com",
        one_time_password="otp",  # pragma: allowlist secret
        server="keepersecurity.com",
        bound_device={"device_token": "tok", "private_key": "key"},  # pragma: allowlist secret
    )
    assert len(pwd) >= 32
    assert len(captured_ui) == 1
    ui = captured_ui[0]
    with pytest.raises(RuntimeError, match="SSO redirect"):
        ui.on_sso_redirect(None)
    with pytest.raises(RuntimeError, match="SSO data-key"):
        ui.on_sso_data_key(None)

    # Also verify _load_session tolerates server=None (os-keychain:// config)
    cfg = tmp_path / "msp-config.json"
    cfg.write_text(json.dumps({"user": "msp@example.com", "server": None}), encoding="utf-8")
    monkeypatch.setattr(mod, "load_config_properties", lambda _p: None)
    monkeypatch.setattr(mod.api, "login", lambda _p: None)
    monkeypatch.setattr(mod.api, "sync_down", lambda _p: None)
    monkeypatch.setattr(mod.api, "query_enterprise", lambda _p, force=True: None)
    loaded = mod._load_session(cfg)
    assert loaded.server == "keepersecurity.com"


# ── PY-04 (fail-closed target_mc KSM under MSP parent vault) ────────────────


def test_py_04_ksm_target_mc_refuses_shared_msp_parent_vault_session() -> None:
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.providers._commander_handlers.ksm import KsmHandler

    shared_params = SimpleNamespace(
        user="msp@acme.com",
        session_token="msp-tok-1",
        record_cache={},
    )
    handler = KsmHandler(
        run_cmd=lambda args: "[]",
        get_keeper_params=lambda: shared_params,
        with_keeper_session_refresh=lambda fn: fn(),
        # Simulate real Commander SwitchToMcCommand mutating same params in-place
        with_mc_context=lambda _mc, fn: fn(shared_params),
        vault_record_ref_for_uid=lambda uid: f"keeper-vault:records:{uid}",
        write_marker=lambda _uid, _marker: False,
        sharing_resolve_record_ref=lambda ref: ref,
        get_manifest_source=lambda: {"schema": "keeper-ksm.v1", "target_mc": 358221},
        get_manifest_name=lambda: "df22-ksm",
        get_app_rows_cache=lambda: None,
        set_app_rows_cache=lambda _rows: None,
        has_app_rows_cache=lambda: False,
        app_rows=lambda: [],
        app_share_rows=lambda _uid, _ref: [],
        ensure_keepercommander_version_for_apply=lambda: None,
        throttle_otat_request_rate=lambda: None,
        supports_secrets_manager_token_add=lambda: True,
        utc_timestamp=lambda: "2026-11-22T00:00:00Z",
    )
    with pytest.raises(CapabilityError, match="MSP parent personal vault"):
        handler.discover_ksm_state()


# ── PY-07 (post-reset sync_down session refresh retry) ──────────────────────


def test_py_07_auth_as_user_retries_sync_down_after_session_refresh(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers._commander_mixins import auth_as_user

    login_passwords: list[str] = []
    sync_calls = {"n": 0}

    monkeypatch.setattr(
        auth_as_user,
        "_pre_approve_devices_for_user",
        lambda _p, _e, *, device_id=None, **_kw: None,
    )
    monkeypatch.setattr(
        auth_as_user,
        "_generate_permanent_password",
        lambda _p, attempt=0: "PermPass!23456789012345678901234",
    )
    monkeypatch.setattr(
        auth_as_user,
        "_create_user_keeper_params",
        lambda *, msp_params, email, one_time_password, target_mc: SimpleNamespace(
            user=email, password=one_time_password, session_token=f"tok-{len(login_passwords)}"
        ),
    )

    def fake_login_flow(params: Any, *, new_password_if_reset_required: str, **_kw: Any) -> None:
        login_passwords.append(params.password)
        params.password = new_password_if_reset_required

    def fake_sync_down(params: Any) -> None:
        sync_calls["n"] += 1
        if sync_calls["n"] == 1:
            raise RuntimeError("session_token: *** Keeper session needs to be refreshed")

    monkeypatch.setattr(auth_as_user, "_run_login_flow", fake_login_flow)
    monkeypatch.setattr(auth_as_user, "_run_sync_down", fake_sync_down)

    params, pwd = auth_as_user.authenticate_as_bootstrapped_user(
        SimpleNamespace(server="keepersecurity.com"),
        email="mc-admin@augenblik.eu",
        one_time_password="OneTimePassword1!",  # pragma: allowlist secret
        target_mc=358221,
    )
    assert sync_calls["n"] == 2
    assert login_passwords == ["OneTimePassword1!", pwd]
    assert params.password == pwd


# ── PY-11 (cold discover_enterprise hydrates record_cache for sidecar) ──────


@pytest.mark.parametrize("owner", [True, False, None])
def test_py_11_discover_enterprise_syncs_empty_record_cache_for_sidecar(
    monkeypatch: pytest.MonkeyPatch,
    owner: bool | None,
) -> None:
    from keepercommander.params import RecordOwner

    sync_called = {"n": 0}
    sidecar_payload = {
        "title": "km_sidecar_index::enterprise::358221::02_py11_cycle",
        "notes": json.dumps(
            {
                "managed": {
                    "nodes": {
                        "1002": {
                            "keeper_uid": "1002",
                            "name": "Engineering",
                            "marker": {
                                "uid_ref": "node.eng",
                                "manager": "keeper-manifest",
                                "manifest": "02_py11_cycle",
                            },
                        }
                    }
                }
            }
        ),
    }
    params = SimpleNamespace(
        session_token="live-tok",
        enterprise={"enterprise_id": 358221},
        record_cache={},
        record_owner_cache={},
    )

    def fake_sync_down(p: Any) -> None:
        sync_called["n"] += 1
        p.record_cache["SIDECAR1"] = {"data_unencrypted": json.dumps(sidecar_payload)}
        if owner is not None:
            p.record_owner_cache["SIDECAR1"] = RecordOwner(owner, "self-account")

    import keepercommander.api as real_kc_api

    monkeypatch.setattr(real_kc_api, "sync_down", fake_sync_down)

    prov = CommanderCliProvider(
        manifest_source={"schema": "keeper-enterprise.v1", "name": "02_py11_cycle"}
    )
    prov._get_keeper_params = lambda: params  # type: ignore[method-assign]
    prov._run_enterprise_info_cmd = lambda args, **_kw: json.dumps(  # type: ignore[method-assign]
        [
            {"node_id": 1001, "name": "Root"},
            {"node_id": 1002, "name": "Engineering", "parent_id": 1001, "parent_node": "Root"},
        ]
        if "-n" in args
        else []
    )
    if owner is not True:
        with pytest.raises(CapabilityError, match="ownership is unproven"):
            prov.discover_enterprise()
        assert sync_called["n"] == 1
        return
    live = prov.discover_enterprise()
    assert sync_called["n"] == 1
    eng = next(n for n in live["nodes"] if n["name"] == "Engineering")
    assert eng["marker"]["manifest"] == "02_py11_cycle"

    # Cold --allow-delete against empty manifest must plan DELETE (not SKIP) for owned node
    empty_manifest = load_enterprise_manifest({"schema": "keeper-enterprise.v1", "nodes": []})
    changes = compute_enterprise_diff(
        empty_manifest, live, manifest_name="02_py11_cycle", allow_delete=True
    )
    eng_change = next(c for c in changes if c.keeper_uid == "1002")
    assert eng_change.kind is ChangeKind.DELETE


# ── PY-15 (vault-health ignores own sharing markers) ────────────────────────


def test_py_15_vault_health_excludes_sharing_markers_from_orphans() -> None:
    from keeper_manifest.cli._report.vault_health import _is_internal_marker_or_sidecar_record

    assert _is_internal_marker_or_sidecar_record(
        {"title": "Keeper Manifest Sharing Marker: 04_vault_sharing"}
    )
    assert _is_internal_marker_or_sidecar_record({"title": "__km_sharing_state:03_sharing"})
    assert _is_internal_marker_or_sidecar_record({"title": "__km_mc:358221"})
    assert not _is_internal_marker_or_sidecar_record({"title": "Production Postgres"})


# ── PY-01 (live discover --provider commander --json) ───────────────────────


def test_py_01_discover_commander_live_json_queries_provider(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from click.testing import CliRunner

    from keeper_manifest.cli.main import main
    from keeper_manifest.core.interfaces import LiveRecord

    class _FakeLiveProvider:
        def __init__(self, **_kw: Any) -> None:
            pass

        def discover(self) -> list[LiveRecord]:
            return [
                LiveRecord(
                    keeper_uid="RecLiveUnm001",
                    resource_type="pamMachine",
                    title="Live Bastion",
                    payload={"host": "10.0.0.5"},
                    marker=None,
                ),
                LiveRecord(
                    keeper_uid="RecLiveMgd002",
                    resource_type="pamMachine",
                    title="Already Managed",
                    payload={"host": "10.0.0.6"},
                    marker={"manager": "keeper-manifest", "manifest": "existing", "uid_ref": "m.1"},
                ),
            ]

    monkeypatch.setattr(
        "keeper_manifest.providers.commander_cli.CommanderCliProvider",
        _FakeLiveProvider,
    )
    res = CliRunner().invoke(
        main,
        ["--provider", "commander", "discover", "--json"],
        catch_exceptions=False,
    )
    assert res.exit_code == 0, res.output
    doc = json.loads(res.stdout)
    titles = [r["title"] for r in doc.get("resources", [])]
    assert titles == ["Live Bastion"]


# ── PY-04 (fresh token / distinct KeeperParams, same MSP user) ──────────────


def test_py_04_ksm_target_mc_refuses_distinct_params_fresh_token_same_msp_user() -> None:
    """Real SwitchToMcCommand returns a new KeeperParams + new session_token for the SAME MSP user."""
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.core.planner import Plan
    from keeper_manifest.providers._commander_handlers.ksm import KsmHandler

    parent_params = SimpleNamespace(
        user="msawczyn+msplab@acme-demo.com",
        session_token="msp-parent-tok-1",
        record_cache={"REC1": {}},
    )
    mc_params = SimpleNamespace(
        user="msawczyn+msplab@acme-demo.com",
        session_token="mc-fresh-tok-2",
        record_cache={"REC1": {}},
    )
    assert mc_params is not parent_params
    assert mc_params.session_token != parent_params.session_token

    list_or_create_called = {"n": 0}

    def _forbid_list() -> list[dict[str, Any]]:
        list_or_create_called["n"] += 1
        return []

    class _ForbidKsmCommand:
        @staticmethod
        def add_new_v5_app(_params: Any, _name: str) -> str:
            list_or_create_called["n"] += 1
            return "SHOULD_NOT_CREATE"

    handler = KsmHandler(
        run_cmd=lambda args: (
            list_or_create_called.__setitem__("n", list_or_create_called["n"] + 1) or "[]"
        ),
        get_keeper_params=lambda: parent_params,
        with_keeper_session_refresh=lambda fn: fn(),
        with_mc_context=lambda _mc, fn: fn(mc_params),
        vault_record_ref_for_uid=lambda uid: f"keeper-vault:records:{uid}",
        write_marker=lambda _uid, _marker: False,
        sharing_resolve_record_ref=lambda ref: ref,
        get_manifest_source=lambda: {"schema": "keeper-ksm.v1", "target_mc": "dogfood-20261122-py"},
        get_manifest_name=lambda: "df22-ksm",
        get_app_rows_cache=lambda: None,
        set_app_rows_cache=lambda _rows: None,
        has_app_rows_cache=lambda: False,
        app_rows=_forbid_list,
        app_share_rows=lambda _uid, _ref: [],
        ensure_keepercommander_version_for_apply=lambda: None,
        throttle_otat_request_rate=lambda: None,
        supports_secrets_manager_token_add=lambda: True,
        utc_timestamp=lambda: "2026-11-22T00:00:00Z",
    )

    with pytest.raises(CapabilityError, match="MSP parent personal vault") as exc_discover:
        handler.discover_ksm_state()
    assert "msp-target-admin-bootstrap.v1" in (exc_discover.value.next_action or "")

    create_change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="app.demo",
        resource_type="ksm_app",
        title="Demo App",
        after={"name": "Demo App"},
    )
    with pytest.raises(CapabilityError, match="MSP parent personal vault"):
        handler.apply_ksm_plan(Plan("df22-ksm", [create_change], ["app.demo"]))

    with pytest.raises(CapabilityError, match="MSP parent personal vault"):
        handler._ksm_create_app_in_mc(
            create_change,
            name="Demo App",
            target_mc="dogfood-20261122-py",
            ksm_command=_ForbidKsmCommand,
            commander_api=None,
        )

    assert list_or_create_called["n"] == 0


def test_py_04_ksm_mixin_refuses_target_mc_before_ksm_call_in_target_session() -> None:
    """_KsmMixin.discover_ksm_state and apply_ksm_plan must fail closed before entering _ksm_call_in_target_session."""
    from keeper_manifest.core.domains.ksm.models_ksm import KsmManifestV1
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.core.planner import Plan

    parent_params = SimpleNamespace(
        user="msawczyn+msplab@acme-demo.com",
        session_token="msp-tok-1",
        record_cache={"REC1": {}},
    )
    mc_params = SimpleNamespace(
        user="msawczyn+msplab@acme-demo.com",
        session_token="mc-tok-2",
        record_cache={"REC1": {}},
    )

    prov = CommanderCliProvider.__new__(CommanderCliProvider)
    prov._manifest_source = {"schema": "keeper-ksm.v1", "target_mc": "dogfood-20261122-py"}
    prov._manifest_name = "04_py_04_ksm_target_mc"
    prov._keeper_params = parent_params
    prov._ksm_app_rows_cache = None
    prov._with_mc_context = lambda _mc, fn: fn(mc_params)  # type: ignore[method-assign]
    prov._ksm_call_in_target_session = lambda *_a, **_kw: pytest.fail(  # type: ignore[method-assign]
        "_ksm_call_in_target_session must not be entered under MSP parent vault"
    )

    with pytest.raises(CapabilityError, match="MSP parent personal vault") as exc_d:
        prov.discover_ksm_state()
    assert "msp-target-admin-bootstrap.v1" in (exc_d.value.next_action or "")

    manifest = KsmManifestV1.model_validate(
        {
            "schema": "keeper-ksm.v1",
            "target_mc": "dogfood-20261122-py",
            "apps": [{"uid_ref": "ksm.app.guard", "name": "Guard App"}],
        }
    )
    chg = Change(
        kind=ChangeKind.CREATE,
        uid_ref="ksm.app.guard",
        resource_type="ksm_app",
        title="Guard App",
        after={"name": "Guard App"},
    )
    with pytest.raises(CapabilityError, match="MSP parent personal vault"):
        prov.apply_ksm_plan(
            Plan("04_py_04_ksm_target_mc", [chg], ["ksm.app.guard"]), manifest=manifest
        )


# ── PY-11 (cold plan_context manifest_name wiring & DELETE ordering) ────────


def test_py_11_plan_context_wires_manifest_name_stem_and_explicit_name_for_cold_allow_delete(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from click.testing import CliRunner
    from keepercommander.params import RecordOwner

    from keeper_manifest.cli.main import main
    from keeper_manifest.providers import commander_cli as cc_mod

    sidecar_payload = {
        "title": "km_sidecar_index::enterprise::root-1001::02_reval22_ent",
        "notes": json.dumps(
            {
                "managed": {
                    "nodes": {
                        "1002": {
                            "keeper_uid": "1002",
                            "name": "Reval22 Engineering",
                            "marker": {
                                "uid_ref": "node.reval_eng",
                                "manager": "keeper-manifest",
                                "manifest": "02_reval22_ent",
                            },
                        }
                    },
                    "roles": {
                        "2001": {
                            "keeper_uid": "2001",
                            "name": "Reval22 Platform Admin",
                            "marker": {
                                "uid_ref": "role.reval_admin",
                                "manager": "keeper-manifest",
                                "manifest": "02_reval22_ent",
                            },
                        }
                    },
                }
            }
        ),
    }

    def _fake_params() -> Any:
        return SimpleNamespace(
            session_token="live-tok",
            enterprise={"nodes": [{"node_id": 1001}]},
            record_cache={"SIDECAR1": {"data_unencrypted": json.dumps(sidecar_payload)}},
            record_owner_cache={"SIDECAR1": RecordOwner(True, "self-account")},
        )

    def _fake_ent_info(_self: Any, args: list[str], **_kw: Any) -> str:
        if "-n" in args:
            return json.dumps(
                [
                    {"node_id": 1001, "name": "Root"},
                    {
                        "node_id": 1002,
                        "name": "Reval22 Engineering",
                        "parent_id": 1001,
                        "parent_node": "Root",
                    },
                ]
            )
        if "-r" in args:
            return json.dumps(
                [
                    {
                        "role_id": 2001,
                        "name": "Reval22 Platform Admin",
                        "node": "Reval22 Engineering",
                        "visible_below": False,
                        "default_role": False,
                        "admin": False,
                    }
                ]
            )
        return "[]"

    monkeypatch.setattr(
        cc_mod.CommanderCliProvider, "_get_keeper_params", lambda self: _fake_params()
    )
    monkeypatch.setattr(cc_mod.CommanderCliProvider, "_run_enterprise_info_cmd", _fake_ent_info)

    # Case A: Cold empty manifest matching original filename stem (no YAML `name:` field)
    same_stem = tmp_path / "02_reval22_ent.yaml"
    same_stem.write_text("schema: keeper-enterprise.v1\nnodes: []\nroles: []\n", encoding="utf-8")
    res_stem = CliRunner().invoke(
        main,
        ["--provider", "commander", "plan", "--allow-delete", "--json", str(same_stem)],
        catch_exceptions=False,
    )
    assert res_stem.exit_code == 2, res_stem.output
    doc_stem = json.loads(res_stem.stdout)
    assert doc_stem["summary"]["delete"] == 2
    deletes = [c for c in doc_stem["changes"] if c["kind"] == "delete"]
    # Dependent role must be deleted before its parent node
    assert [c["resource_type"] for c in deletes] == ["enterprise_role", "enterprise_node"]

    # Case B: Different filename with explicit `name: 02_reval22_ent`
    explicit_destroy = tmp_path / "destroy_reval.yaml"
    explicit_destroy.write_text(
        "schema: keeper-enterprise.v1\nname: 02_reval22_ent\nnodes: []\nroles: []\n",
        encoding="utf-8",
    )
    res_named = CliRunner().invoke(
        main,
        ["--provider", "commander", "plan", "--allow-delete", "--json", str(explicit_destroy)],
        catch_exceptions=False,
    )
    assert res_named.exit_code == 2, res_named.output
    doc_named = json.loads(res_named.stdout)
    assert doc_named["manifest_name"] == "02_reval22_ent"
    assert doc_named["summary"]["delete"] == 2

    # Case C: Unrelated filename without `name:` must NOT delete objects owned by `02_reval22_ent`
    unrelated = tmp_path / "unrelated_cleanup.yaml"
    unrelated.write_text("schema: keeper-enterprise.v1\nnodes: []\nroles: []\n", encoding="utf-8")
    res_other = CliRunner().invoke(
        main,
        ["--provider", "commander", "plan", "--allow-delete", "--json", str(unrelated)],
        catch_exceptions=False,
    )
    assert res_other.exit_code == 0, res_other.output
    doc_other = json.loads(res_other.stdout)
    assert doc_other["summary"]["delete"] == 0


# ── PY-NEW-02 (apply --json preserves mismatch outcomes on exit 5) ──────────


def test_py_new_02_apply_json_includes_mismatch_outcome_on_exit_5(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from click.testing import CliRunner

    cli_main = importlib.import_module("keeper_manifest.cli.main")
    from keeper_manifest.core.outcome_helpers import mismatch_outcome

    manifest_file = tmp_path / "02_reval22_ent.yaml"
    manifest_file.write_text(
        "schema: keeper-enterprise.v1\n"
        "nodes:\n"
        "  - uid_ref: node.root\n"
        "    name: Root\n"
        "    external: true\n"
        "roles:\n"
        "  - uid_ref: role.reval_admin\n"
        "    name: Reval22 Platform Admin\n"
        "    node_uid_ref: keeper-enterprise:nodes:node.root\n"
        "    enforcements:\n"
        "      disallow_plaintext_passwords: true\n",
        encoding="utf-8",
    )

    class _FakeEnterpriseProvider:
        def _context_identity_for_params(self, _params: Any = None) -> Any:
            from keeper_manifest.core.planner import ContextIdentity

            return ContextIdentity(
                provider="commander",
                tenant_id="https://synthetic.example",
                principal="synthetic@example.invalid",
            )

        def discover_enterprise(self) -> dict[str, Any]:
            from keeper_manifest.core.metadata import encode_marker

            return {
                "nodes": [{"uid_ref": "node.1001", "keeper_uid": "1001", "name": "Root"}],
                "roles": [
                    {
                        "uid_ref": "role.2001",
                        "keeper_uid": "2001",
                        "name": "Reval22 Platform Admin",
                        "node_uid_ref": "keeper-enterprise:nodes:node.1001",
                        "marker": encode_marker(
                            uid_ref="role.2001",
                            manifest="02_reval22_ent",
                            resource_type="enterprise_role",
                        ),
                    }
                ],
                "users": [],
                "teams": [],
            }

        def apply_enterprise_plan(
            self, plan: Any, *, manifest: Any = None, dry_run: bool = False
        ) -> list[Any]:
            role_chg = next(c for c in plan.changes if c.uid_ref == "role.reval_admin")
            return [
                mismatch_outcome(
                    role_chg,
                    "update",
                    {
                        "dry_run": False,
                        "unapplied_fields": ["enforcements.disallow_plaintext_passwords"],
                    },
                    keeper_uid="2001",
                )
            ]

    monkeypatch.setattr(cli_main, "_make_provider", lambda *a, **kw: _FakeEnterpriseProvider())

    import click

    monkeypatch.setattr(click, "confirm", lambda *a, **kw: True)
    res = CliRunner().invoke(
        cli_main.main,
        ["--provider", "commander", "apply", "--json", str(manifest_file)],
        catch_exceptions=False,
    )
    assert res.exit_code == 5, res.output
    doc = json.loads(res.stdout)
    assert doc["ok"] is False
    assert "mismatch" in doc["error"]
    assert len(doc["outcomes"]) == 1
    out0 = doc["outcomes"][0]
    assert out0["uid_ref"] == "role.reval_admin"
    assert out0["verification_state"] == "mismatch"
    assert out0["details"]["unapplied_fields"] == ["enforcements.disallow_plaintext_passwords"]


def test_py_11_apply_enterprise_deletes_roles_before_parent_node_even_when_node_sorts_first_alphabetically(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Empty-manifest Plan.ordered() sorts deletes by title; apply must still delete roles before parent nodes."""
    from keeper_manifest.core.planner import Plan

    ent_state: dict[str, Any] = {
        "nodes": [
            {"node_id": 1001, "data": {"displayname": "Root"}},
            {"node_id": 1002, "parent_id": 1001, "data": {"displayname": "Reval22 Engineering"}},
        ],
        "roles": [
            {"role_id": 2001, "node_id": 1002, "data": {"displayname": "Reval22 Platform Admin"}},
        ],
        "teams": [],
        "users": [],
    }
    from keeper_manifest.core.metadata import encode_marker
    from keeper_manifest.providers._commander import enterprise as ent_mod

    params = SimpleNamespace(enterprise=ent_state, record_cache={}, record_owner_cache={})
    params.record_cache["SC_1"] = {
        "data_unencrypted": json.dumps(
            {
                "type": "general",
                "title": ent_mod._enterprise_sidecar_title(params, "02_reval22_ent"),
                "notes": json.dumps(
                    {
                        "kind": "km_sidecar_index",
                        "family": "keeper-enterprise.v1",
                        "enterprise_id": ent_mod._enterprise_sidecar_enterprise_id(params),
                        "manifest": "02_reval22_ent",
                        "managed": {
                            "nodes": {
                                "1002": {
                                    "uid_ref": "node.1002",
                                    "keeper_uid": "1002",
                                    "marker": encode_marker(
                                        uid_ref="node.1002",
                                        manifest="02_reval22_ent",
                                        resource_type="enterprise_node",
                                    ),
                                }
                            },
                            "roles": {
                                "2001": {
                                    "uid_ref": "role.2001",
                                    "keeper_uid": "2001",
                                    "marker": encode_marker(
                                        uid_ref="role.2001",
                                        manifest="02_reval22_ent",
                                        resource_type="enterprise_role",
                                    ),
                                }
                            },
                        },
                    }
                ),
            }
        )
    }
    params.record_owner_cache["SC_1"] = SimpleNamespace(owner=True, account="self")
    delete_sequence: list[tuple[str, str]] = []

    class _FakeRoleCmd:
        def execute(self, _p: Any, **kw: Any) -> None:
            rid = str(kw["role"][0])
            delete_sequence.append(("role", rid))
            ent_state["roles"] = [r for r in ent_state["roles"] if str(r["role_id"]) != rid]

    class _FakeNodeCmd:
        def execute(self, _p: Any, **kw: Any) -> None:
            nid = str(kw["node"][0])
            delete_sequence.append(("node", nid))
            ent_state["nodes"] = [n for n in ent_state["nodes"] if str(n["node_id"]) != nid]

    fake_api = SimpleNamespace(
        execute_batch=None,
        query_enterprise=lambda _p, **_kw: None,
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.enterprise.enterprise_role_command_class",
        lambda: _FakeRoleCmd,
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.enterprise.enterprise_node_command_class",
        lambda: _FakeNodeCmd,
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.enterprise.keeper_api_module",
        lambda: fake_api,
    )

    handler = _make_enterprise_handler()
    # Ordering-only command stubs do not supply a native sidecar write transport.
    monkeypatch.setattr(handler, "_sync_enterprise_ownership_sidecar", lambda *args: None)
    node_del = Change(
        kind=ChangeKind.DELETE,
        uid_ref="node.1002",
        resource_type="enterprise_node",
        title="Reval22 Engineering",  # Alphabetically BEFORE "Reval22 Platform Admin"
        keeper_uid="1002",
        before={"name": "Reval22 Engineering"},
    )
    role_del = Change(
        kind=ChangeKind.DELETE,
        uid_ref="role.2001",
        resource_type="enterprise_role",
        title="Reval22 Platform Admin",
        keeper_uid="2001",
        before={"name": "Reval22 Platform Admin"},
    )
    plan = Plan("02_reval22_ent", [node_del, role_del], [], allow_delete=True)
    outcomes = handler.apply_enterprise_plan_inner(plan, None, params, dry_run=False)
    assert delete_sequence == [("role", "2001"), ("node", "1002")]
    assert [o.action for o in outcomes] == ["delete", "delete"]
