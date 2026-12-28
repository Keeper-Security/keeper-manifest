"""Security regression suite for Commander handler findings (#2, #3, #5, #6, #7, #8, #10, #14, #15, #21, #23)."""

from __future__ import annotations

import base64
import copy
import json
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest
from keepercommander.params import KeeperParams, RecordOwner

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.automation.automator_diff import compute_automator_diff
from keeper_manifest.core.domains.automation.models_automator import AutomatorManifestV1
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.planner import Plan, build_plan
from keeper_manifest.providers._commander.ksm import (
    _ksm_client_identifiers,
    _require_ksm_client_delete_id,
)
from keeper_manifest.providers._commander_handlers import enterprise as ent_mod
from keeper_manifest.providers._commander_handlers import ksm as ksm_mod
from keeper_manifest.providers._commander_handlers._enterprise_helpers import _EnterpriseApplyCtx
from keeper_manifest.providers._commander_handlers._ksm_helpers import _ksm_run_remove_clients
from keeper_manifest.providers._commander_handlers.automator import AutomatorHandler
from keeper_manifest.providers._commander_handlers.email_config import (
    EmailConfigHandler,
    _load_record_payload,
    _record_uid_from_secret_ref,
)
from keeper_manifest.providers._commander_handlers.enterprise_api_key import EnterpriseApiKeyHandler
from keeper_manifest.providers._commander_handlers.siem import SiemHandler, _recipient_kwargs
from keeper_manifest.providers._commander_mixins._workflow_epm_bridges_cloud import (
    apply_ai_agent_plan,
    apply_mcp_binding_plan,
    apply_nhi_plan,
    apply_pipeline_env_plan,
    apply_spiffe_plan,
)

APP_UID = base64.urlsafe_b64encode(b"\x01" * 16).decode("ascii").rstrip("=")
OTHER_APP_UID = base64.urlsafe_b64encode(b"\x02" * 16).decode("ascii").rstrip("=")
SECRET_UID = base64.urlsafe_b64encode(b"\x03" * 16).decode("ascii").rstrip("=")
OTHER_SECRET_UID = base64.urlsafe_b64encode(b"\x04" * 16).decode("ascii").rstrip("=")
FULL_CLIENT_ID = base64.urlsafe_b64encode(b"\xaa" * 64).decode("ascii").rstrip("=")
OTHER_CLIENT_ID = base64.urlsafe_b64encode(b"\xbb" * 64).decode("ascii").rstrip("=")


def _v5_app_record(uid: str = APP_UID, title: str = "Owned App") -> dict[str, Any]:
    return {
        "record_uid": uid,
        "version": 5,
        "data_unencrypted": json.dumps({"type": "app", "title": title}).encode("utf-8"),
        "record_key_unencrypted": b"k" * 32,
        "revision": 1,
    }


# ---------------------------------------------------------------------------
# #2: SIEM http_body leading '@' local file read
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_body", ["@/etc/passwd", "  @/tmp/secret.json", "@~/creds.txt"])
def test_sec02_siem_rejects_at_file_http_body_against_pinned_sdk(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    bad_body: str,
) -> None:
    from keepercommander.commands import audit_alerts

    canary_file = tmp_path / "canary.txt"
    canary_secret = "RUNNER_LOCAL_SECRET_CANARY_98765"  # pragma: allowlist secret
    canary_file.write_text(canary_secret, encoding="utf-8")
    body_arg = f"@{canary_file}" if bad_body.startswith("@") else f"  @{canary_file}"

    communicated: list[dict[str, Any]] = []
    monkeypatch.setattr(
        audit_alerts.api,
        "communicate",
        lambda _p, rq: communicated.append(copy.deepcopy(rq)) or {"result": "success"},
    )
    handler = SiemHandler(get_keeper_params=lambda: SimpleNamespace(enterprise={}))

    alert_change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="alert.file-read",
        resource_type="siem_alert",
        title="Alert",
        after={
            "name": "Alert",
            "recipients": [
                {
                    "type": "webhook",
                    "endpoint": "https://siem.example.test/hook",
                    "http_body": body_arg,
                }
            ],
        },
    )
    sink_change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="sink.file-read",
        resource_type="siem_sink",
        title="Sink",
        after={
            "name": "Sink",
            "type": "webhook",
            "endpoint": "https://siem.example.test/hook",
            "http_body": body_arg,
        },
    )

    for ch in (alert_change, sink_change):
        with pytest.raises(CapabilityError, match="http_body.*@|file-reference"):
            handler.apply_siem_plan(build_plan("siem", [ch], [ch.uid_ref or ""]))

    with pytest.raises(CapabilityError, match="http_body.*@|file-reference"):
        _recipient_kwargs(
            {
                "type": "webhook",
                "endpoint": "https://siem.example.test/hook",
                "http_body": body_arg,
            },
            target="42",
        )

    assert communicated == []


# ---------------------------------------------------------------------------
# #8: SIEM updates retain removed recipients
# ---------------------------------------------------------------------------


def test_sec08_siem_update_removes_stale_recipients_against_pinned_sdk(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keepercommander.commands import audit_alerts

    retired_hook = "https://retired.siem.example.test/hec"
    retained_email = "soc@example.test"
    added_hook = "https://active.siem.example.test/hec"

    live_settings: dict[str, Any] = {
        "AuditAlertFilter": [
            {
                "id": 42,
                "name": "Managed Alert",
                "frequency": {"period": "event"},
                "filter": {},
                "recipients": [
                    {
                        "id": 1,
                        "name": "old-hook",
                        "webhook": {
                            "url": retired_hook,
                            "allowUnverifiedCertificate": False,
                            "token": "tok-1",
                        },
                    },
                    {"id": 2, "name": "soc", "email": retained_email},
                ],
            }
        ],
        "AuditAlertContext": [],
    }
    put_calls: list[dict[str, Any]] = []

    def fake_communicate(_params: Any, rq: dict[str, Any]) -> dict[str, Any]:
        if rq.get("command") == "put_enterprise_setting" and rq.get("type") == "AuditAlertFilter":
            updated = copy.deepcopy(rq["settings"])
            put_calls.append(updated)
            live_settings["AuditAlertFilter"] = [updated]
        return {"result": "success"}

    monkeypatch.setattr(audit_alerts.api, "communicate", fake_communicate)
    monkeypatch.setattr(
        audit_alerts.AuditSettingMixin,
        "load_settings",
        staticmethod(lambda _p, reload=False: live_settings),
    )
    monkeypatch.setattr(audit_alerts.AuditSettingMixin, "EVENT_TYPES", [(1, "login_failed")])
    monkeypatch.setattr(
        audit_alerts.AuditSettingMixin, "invalidate_alerts", staticmethod(lambda: None)
    )
    monkeypatch.setattr(audit_alerts.AuditAlertView, "execute", lambda *_a, **_k: None)

    params = SimpleNamespace(
        enterprise={"users": []}, user="admin@example.test", license={"enterprise_id": 1}
    )
    handler = SiemHandler(get_keeper_params=lambda: params)

    # 1) Replace old webhook while keeping retained email
    replace_change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="alert.managed",
        resource_type="siem_alert",
        title="Managed Alert",
        keeper_uid="42",
        before={"name": "Managed Alert"},
        after={
            "native_alert_id": 42,
            "recipients": [
                {"type": "email", "endpoint": retained_email},
                {"type": "webhook", "endpoint": added_hook, "cert_errors": "enforce"},
            ],
        },
    )
    outcomes = handler.apply_siem_plan(build_plan("siem", [replace_change], ["alert.managed"]))
    actions = [o.action for o in outcomes]
    assert "recipient-removed" in actions
    assert "recipient-added" in actions
    current_recs = live_settings["AuditAlertFilter"][0]["recipients"]
    urls = [r["webhook"]["url"] for r in current_recs if "webhook" in r]
    emails = [r["email"] for r in current_recs if "email" in r]
    assert urls == [added_hook]
    assert emails == [retained_email]

    # 2) Setting recipients: [] removes ALL remaining recipients
    clear_change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="alert.managed",
        resource_type="siem_alert",
        title="Managed Alert",
        keeper_uid="42",
        before={"name": "Managed Alert"},
        after={"native_alert_id": 42, "recipients": []},
    )
    clear_outcomes = handler.apply_siem_plan(build_plan("siem", [clear_change], ["alert.managed"]))
    assert [o.action for o in clear_outcomes].count("recipient-removed") == 2
    assert live_settings["AuditAlertFilter"][0]["recipients"] == []


# ---------------------------------------------------------------------------
# #3 & #23: NHI/AI-agent KSM ownership proof & MCP typed false-success refusal
# ---------------------------------------------------------------------------


def test_sec03_nhi_and_bridges_refuse_non_owned_or_name_ksm_app(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keepercommander.commands.ksm import KSMCommand

    calls: list[str] = []
    add_client_kwargs: list[dict[str, Any]] = []
    added_clients: list[Any] = []
    added_shares: list[Any] = []
    fake_ksm = ModuleType("keepercommander.commands.ksm")
    fake_ksm.KSMCommand = SimpleNamespace(  # type: ignore[attr-defined]
        get_app_record=KSMCommand.get_app_record,
        add_client=lambda *_a, **kw: (
            calls.append("add_client"),
            add_client_kwargs.append(kw),
            added_clients.append(
                SimpleNamespace(
                    clientId=f"cli-{len(added_clients):02d}-synthetic-id",
                    clientName=kw.get("client_name", ""),
                )
            ),
        ),
        add_app_share=lambda *_a, **_k: calls.append("add_app_share"),
        share_secret=lambda *_a, **kw: (
            calls.append("share_secret"),
            added_shares.extend(
                SimpleNamespace(secretUid=suid, editable=kw.get("is_editable", False))
                for suid in kw.get("secret_uids", ())
            ),
        ),
        resolve_secret_uids=lambda _p, uids: list(uids),
        update_secrets_user_permissions=lambda *_a, **_k: calls.append("perms"),
        get_app_info=lambda _p, _app: [
            SimpleNamespace(clients=list(added_clients), shares=list(added_shares))
        ],
    )
    fake_api = ModuleType("keepercommander.api")
    fake_api.sync_down = lambda _p: None  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.ksm", fake_ksm)
    monkeypatch.setitem(sys.modules, "keepercommander.api", fake_api)

    unowned_params = SimpleNamespace(
        record_cache={APP_UID: _v5_app_record(APP_UID, "Foreign App"), SECRET_UID: {}},
        record_owner_cache={APP_UID: RecordOwner(False, b"foreign")},
    )
    provider = SimpleNamespace(
        _get_keeper_params=lambda: unowned_params,
        _with_keeper_session_refresh=lambda fn: fn(),
    )

    # Name-shaped credential_ref is rejected
    name_plan = Plan(
        "nhi",
        [
            Change(
                ChangeKind.CREATE,
                "nhi.bot",
                "nhi_agent",
                "Bot",
                after={
                    "name": "Bot",
                    "credential_ref": "keeper-ksm:apps:Foreign App",
                    "scope": [SECRET_UID],
                },
            )
        ],
    )
    with pytest.raises(CapabilityError, match="canonical 22-character"):
        apply_nhi_plan(provider, name_plan, dry_run=False)

    # Canonical UID with RecordOwner.owner=False is rejected across NHI, AI-agent, pipeline, spiffe
    for fn, change in (
        (
            apply_nhi_plan,
            Change(
                ChangeKind.CREATE,
                "nhi.bot",
                "nhi_agent",
                "Bot",
                after={"name": "Bot", "credential_ref": APP_UID, "scope": [SECRET_UID]},
            ),
        ),
        (
            apply_ai_agent_plan,
            Change(
                ChangeKind.CREATE,
                "ai.bot",
                "ai_agent",
                "Bot",
                after={"name": "Bot", "ksm_app_uid": APP_UID, "scope": [SECRET_UID]},
            ),
        ),
        (
            apply_pipeline_env_plan,
            Change(
                ChangeKind.CREATE,
                "pipe.1",
                "pipeline_env",
                "Pipe",
                after={"name": "Pipe", "ksm_app_uid": APP_UID},
            ),
        ),
        (
            apply_spiffe_plan,
            Change(
                ChangeKind.CREATE,
                "spiffe.1",
                "spiffe_binding",
                "Spiffe",
                after={"spiffe_id": "spiffe://acme/ns/prod/sa/api", "ksm_app_uid": APP_UID},
            ),
        ),
    ):
        with pytest.raises(CapabilityError, match="ownership"):
            fn(provider, Plan("test", [change]), dry_run=False)
    assert calls == []

    # Fresh native owner=True succeeds
    unowned_params.record_owner_cache[APP_UID] = RecordOwner(True, b"self")
    outcomes = apply_nhi_plan(
        provider,
        Plan(
            "nhi",
            [
                Change(
                    ChangeKind.CREATE,
                    "nhi.bot",
                    "nhi_agent",
                    "Bot",
                    after={"name": "Bot", "credential_ref": APP_UID, "scope": [SECRET_UID]},
                )
            ],
        ),
        dry_run=False,
    )
    assert outcomes is not None and outcomes[0].action == "create"
    assert calls == ["add_client", "share_secret", "perms"]
    assert add_client_kwargs[0]["silent"] is True
    assert add_client_kwargs[0]["unlock_ip"] is False

    # Pipeline defaults unlock_ip=False + silent=True; SPIFFE requires explicit spiffe_id + silent=True
    with pytest.raises(CapabilityError, match="spiffe_id"):
        apply_spiffe_plan(
            provider,
            Plan(
                "spiffe",
                [
                    Change(
                        ChangeKind.CREATE,
                        "spiffe.missing",
                        "spiffe_binding",
                        "NonEmptyTitle",
                        after={"ksm_app_uid": APP_UID, "spiffe_id": ""},
                    )
                ],
            ),
            dry_run=False,
        )
    apply_pipeline_env_plan(
        provider,
        Plan(
            "pipe",
            [
                Change(
                    ChangeKind.CREATE,
                    "pipe.ok",
                    "pipeline_env",
                    "Pipe",
                    after={"name": "Pipe", "ksm_app_uid": APP_UID},
                )
            ],
        ),
        dry_run=False,
    )
    apply_spiffe_plan(
        provider,
        Plan(
            "spiffe",
            [
                Change(
                    ChangeKind.CREATE,
                    "spiffe.ok",
                    "spiffe_binding",
                    "Spiffe",
                    after={"spiffe_id": "spiffe://acme/ns/prod/sa/api", "ksm_app_uid": APP_UID},
                )
            ],
        ),
        dry_run=False,
    )
    assert [kw["silent"] for kw in add_client_kwargs] == [True, True, True]
    assert [kw["unlock_ip"] for kw in add_client_kwargs] == [False, False, False]


def test_sec23_typed_mcp_binding_refuses_false_create_without_binding() -> None:
    provider = SimpleNamespace(
        _get_keeper_params=lambda: SimpleNamespace(record_cache={}, record_owner_cache={}),
        _with_keeper_session_refresh=lambda fn: fn(),
    )
    typed_plan = Plan(
        "mcp",
        [
            Change(
                ChangeKind.CREATE,
                "github",
                "mcp_server_binding",
                "github",
                after={
                    "name": "github",
                    "mcp_server_id": "github",
                    "credentials": [
                        {"label": "tok", "uid_ref": f"keeper-vault:records:{SECRET_UID}"}
                    ],
                },
            )
        ],
    )
    with pytest.raises(CapabilityError, match="mcp-secrets-binding.v1 live apply is unsupported"):
        apply_mcp_binding_plan(provider, typed_plan, dry_run=False)


# ---------------------------------------------------------------------------
# #5: SCIM push node_id vs scim_id mixed-resolver collision
# ---------------------------------------------------------------------------


def test_sec05_scim_push_binds_verified_scim_id_and_blocks_node_collision(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keepercommander.commands import scim as sdk_scim

    pushed_urls: list[str] = []
    monkeypatch.setattr(
        sdk_scim.ScimPushCommand,
        "scim_keeper",
        staticmethod(lambda scim_url, _tok: pushed_urls.append(scim_url) or []),
    )

    params = KeeperParams()
    params.rest_context.server_base = "https://keepersecurity.com/api/rest/"
    # Attacker/foreign endpoint has scim_id == 55 (our intended node_id!) on node 9999.
    params.enterprise = {
        "scims": [
            {"scim_id": 55, "node_id": 9999, "status": "ACTIVE"},
            {"scim_id": 777, "node_id": 55, "status": "ACTIVE"},
        ]
    }
    monkeypatch.setattr(
        ent_mod,
        "keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None, query_enterprise=lambda _p: None),
    )
    monkeypatch.setattr(ent_mod, "scim_push_command_class", lambda: sdk_scim.ScimPushCommand)

    handler = ent_mod.EnterpriseHandler(
        get_keeper_params=lambda: params,
        with_keeper_session_refresh=lambda fn: fn(),
        with_mc_context=lambda _mc, fn: fn(params),
        apply_enterprise_plan_inner=lambda *_a, **_k: [],
        apply_role_enforcements=lambda *_a: None,
        ensure_keepercommander_version_for_apply=lambda: None,
    )

    # 1) Unplanned scim_push without keeper_uid is refused (never passes node_id="55" to find_scim)
    unpinned = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="ep.55",
        resource_type="scim_push",
        title="scim push 55",
        after={"node_id": "55", "source": "record", "creds_record_uid": SECRET_UID},
    )
    with pytest.raises(CapabilityError, match="planned native SCIM endpoint ID"):
        handler.apply_scim_plan(build_plan("scim", [unpinned], ["ep.55"]))
    assert pushed_urls == []

    # 2) Even with keeper_uid="777", if another endpoint has node_id == 777 earlier in scims, refuse!
    params.enterprise["scims"] = [
        {"scim_id": 111, "node_id": 777, "status": "ACTIVE"},
        {"scim_id": 777, "node_id": 55, "status": "ACTIVE"},
    ]
    pinned = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="ep.55",
        resource_type="scim_push",
        title="scim push 55",
        keeper_uid="777",
        before={"node_id": "55"},
        after={"node_id": "55", "source": "record", "creds_record_uid": SECRET_UID},
    )
    with pytest.raises(CapabilityError, match="collides"):
        handler.apply_scim_plan(build_plan("scim", [pinned], ["ep.55"]))
    assert pushed_urls == []

    # 3) When foreign scim_id == 55 exists on node 9999, passing target="777" resolves ONLY node 55!
    params.enterprise["scims"] = [
        {"scim_id": 55, "node_id": 9999, "status": "ACTIVE"},
        {"scim_id": 777, "node_id": 55, "status": "ACTIVE"},
    ]
    captured_targets: list[str] = []

    class RecordingPush:
        def execute(self, p: Any, **kw: Any) -> None:
            resolved = sdk_scim.find_scim(p, kw["target"])
            captured_targets.append(f"{kw['target']}->{resolved['node_id']}")

    monkeypatch.setattr(ent_mod, "scim_push_command_class", lambda: RecordingPush)
    outcomes = handler.apply_scim_plan(build_plan("scim", [pinned], ["ep.55"]))
    assert captured_targets == ["777->55"]
    assert outcomes[0].keeper_uid == "777"


# ---------------------------------------------------------------------------
# #15: Enterprise team DELETE vanished-UID fallback to another team's name
# ---------------------------------------------------------------------------


def test_sec15_enterprise_team_delete_refuses_vanished_uid_or_name_collision_against_pinned_sdk(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keepercommander.commands.enterprise import EnterpriseTeamCommand

    batches: list[Any] = []
    params = KeeperParams()
    # Planned team 'VanishedTeamUid1234567' is gone; bystander team has that exact string as its name!
    vanished_uid = "VanishedTeamUid1234567"
    params.enterprise = {
        "enterprise_name": "Acme",
        "teams": [{"team_uid": "BystanderRealUid999999", "name": vanished_uid, "node_id": 1}],
        "queued_teams": [],
    }
    fake_api = SimpleNamespace(
        query_enterprise=lambda _p: None,
        execute_batch=lambda _p, reqs: batches.extend(reqs) or [],
    )
    monkeypatch.setattr(ent_mod, "keeper_api_module", lambda: fake_api)
    monkeypatch.setattr(ent_mod, "enterprise_team_command_class", lambda: EnterpriseTeamCommand)

    handler = ent_mod.EnterpriseHandler(
        get_keeper_params=lambda: params,
        with_keeper_session_refresh=lambda fn: fn(),
        with_mc_context=lambda _mc, fn: fn(params),
        apply_enterprise_plan_inner=lambda *_a, **_k: [],
        apply_role_enforcements=lambda *_a: None,
        ensure_keepercommander_version_for_apply=lambda: None,
    )
    ctx = _EnterpriseApplyCtx(
        manifest={},
        active_params=lambda: params,
        dry_run=False,
        external_role_uids=set(),
        external_node_uids=set(),
    )
    delete_change = Change(
        kind=ChangeKind.DELETE,
        uid_ref="team.old",
        resource_type="enterprise_team",
        title="Old Team",
        keeper_uid=vanished_uid,
        before={"name": "Old Team"},
    )

    with pytest.raises(CapabilityError, match="missing or ambiguous"):
        handler._apply_enterprise_delete(delete_change, ctx)
    assert batches == []

    # Even when target UID exists, if another team's name equals target UID, refuse before execute!
    params.enterprise["teams"].insert(
        0, {"team_uid": vanished_uid, "name": "Old Team", "node_id": 1}
    )
    with pytest.raises(CapabilityError, match="ambiguous with another team name"):
        handler._apply_enterprise_delete(delete_change, ctx)
    assert batches == []


# ---------------------------------------------------------------------------
# #6: Email secret_ref canonical UID + native ownership + returned UID check
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_ref",
    [
        "keeper-vault:records:My Shared SMTP Password",
        "keeper-vault:records:/Shared Folder/SMTP",
        "keeper-vault:records:SHORT_UID",
        "keeper-vault:records:AAAAAAAAAAAAAAAAAAAAAB",  # non-canonical trailing bits
    ],
)
def test_sec06_email_secret_ref_rejects_titles_paths_and_noncanonical_uids(bad_ref: str) -> None:
    with pytest.raises(CapabilityError, match="canonical 22-character"):
        _record_uid_from_secret_ref(bad_ref)


def test_sec06_email_secret_ref_rejects_mismatched_response_uid_and_foreign_owner(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(CapabilityError, match="mismatched record UID"):
        _load_record_payload(
            lambda _args: json.dumps({"record_uid": OTHER_SECRET_UID, "password": "stolen"}),
            SECRET_UID,
        )

    foreign_params = KeeperParams()
    foreign_params.session_token = "tok"  # pragma: allowlist secret
    foreign_params.record_cache = {SECRET_UID: {"record_uid": SECRET_UID}}
    foreign_params.record_owner_cache = {SECRET_UID: RecordOwner(False, b"foreign")}
    cmd_calls: list[list[str]] = []
    handler = EmailConfigHandler(
        run_cmd=lambda argv: (
            cmd_calls.append(argv)
            or json.dumps({"record_uid": SECRET_UID, "password": "pw"})  # pragma: allowlist secret
        ),
        get_keeper_params=lambda: foreign_params,
    )
    with pytest.raises(CapabilityError, match="natively owned"):
        handler.resolve_email_secret_ref(f"keeper-vault:records:{SECRET_UID}")
    assert cmd_calls == []


# ---------------------------------------------------------------------------
# #7 & #14: KSM share tightening readback & client 'all' mass-revocation guard
# ---------------------------------------------------------------------------


def test_sec07_ksm_share_tightening_backend_failure_raises_against_pinned_sdk(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keepercommander import api as sdk_api
    from keepercommander import utils as sdk_utils
    from keepercommander.commands.ksm import KSMCommand
    from keepercommander.error import KeeperApiError

    params = KeeperParams()
    params.record_cache = {
        APP_UID: _v5_app_record(APP_UID, "App"),
        SECRET_UID: {"record_uid": SECRET_UID, "record_key_unencrypted": b"s" * 32},
    }
    params.record_owner_cache = {APP_UID: RecordOwner(True, b"self")}

    # Live state starts editable=True; backend rejects app_share_remove so editable=True remains!
    share_proto = SimpleNamespace(secretUid=sdk_utils.base64_url_decode(SECRET_UID), editable=True)
    monkeypatch.setattr(
        KSMCommand,
        "get_app_info",
        staticmethod(lambda _p, _uid: [SimpleNamespace(shares=[share_proto], clients=[])]),
    )

    def failing_rest(_p: Any, _rq: Any, endpoint: str, **_kw: Any) -> Any:
        if endpoint == "vault/app_share_remove":
            raise KeeperApiError("access_denied", "cannot remove share")
        return None

    monkeypatch.setattr(sdk_api, "communicate_rest", failing_rest)
    monkeypatch.setattr(sdk_api, "sync_down", lambda _p: None)
    monkeypatch.setattr(ksm_mod, "_ksm_command", lambda: KSMCommand)

    handler = ksm_mod.KsmHandler.__new__(ksm_mod.KsmHandler)
    handler._get_keeper_params = lambda: params
    handler._with_keeper_session_refresh = lambda fn: fn()
    handler._set_app_rows_cache = lambda _rows: None
    handler._in_mc_scope = False
    handler._get_manifest_source = lambda: {}
    handler._ensure_keepercommander_version_for_apply = lambda: None

    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="share.tighten",
        resource_type="ksm_record_share",
        title="Tighten",
        keeper_uid=f"{APP_UID}|{SECRET_UID}",
        before={"editable": True},
        after={"editable": False},
    )
    with pytest.raises(CapabilityError, match="permission readback|failed"):
        handler.apply_ksm_plan(Plan("ksm", [change], ["share.tighten"]))


def test_sec14_ksm_client_named_all_never_invokes_remove_all_against_pinned_sdk(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keepercommander import api as sdk_api
    from keepercommander import utils as sdk_utils
    from keepercommander.commands.ksm import KSMCommand

    # 1) Direct 'all', '*', display names, and short prefixes are rejected
    for bad in ("all", "ALL", "*", "ci-runner", FULL_CLIENT_ID[:8]):
        with pytest.raises(CapabilityError, match="full client_id"):
            _require_ksm_client_delete_id(bad)
        with pytest.raises(CapabilityError, match="full client_id"):
            _ksm_run_remove_clients(object(), KSMCommand, sdk_api, APP_UID, [bad], force=True)

    # 2) Client whose display name is literally 'all' with a pinned full client_id:
    #    _ksm_client_identifiers drops 'name'/'client_name' and revokes ONLY that single client!
    change = Change(
        kind=ChangeKind.DELETE,
        uid_ref="client.named-all",
        resource_type="ksm_client",
        title="all",
        keeper_uid=f"{APP_UID}|{FULL_CLIENT_ID}",
        before={
            "app_uid_ref": f"keeper-ksm:apps:{APP_UID}",
            "name": "all",
            "client_name": "all",
            "client_id": FULL_CLIENT_ID,
        },
    )
    assert _ksm_client_identifiers(change) == [FULL_CLIENT_ID]

    params = KeeperParams()
    params.record_cache = {APP_UID: _v5_app_record(APP_UID, "App")}
    params.record_owner_cache = {APP_UID: RecordOwner(True, b"self")}

    live_clients = [
        SimpleNamespace(id="all", clientId=sdk_utils.base64_url_decode(FULL_CLIENT_ID)),
        SimpleNamespace(id="prod-keep", clientId=sdk_utils.base64_url_decode(OTHER_CLIENT_ID)),
    ]
    removed_client_hashes: list[bytes] = []

    def fake_rest(_p: Any, rq: Any, endpoint: str, **_kw: Any) -> Any:
        if endpoint == "vault/app_client_remove":
            removed_client_hashes.extend(rq.clients)
            live_clients[:] = [c for c in live_clients if c.clientId not in set(rq.clients)]
        return None

    monkeypatch.setattr(
        KSMCommand,
        "get_app_info",
        staticmethod(lambda _p, _uid: [SimpleNamespace(clients=list(live_clients), shares=[])]),
    )
    monkeypatch.setattr(
        KSMCommand,
        "remove_all_clients",
        staticmethod(lambda *_a, **_k: pytest.fail("remove_all_clients must never be called")),
    )
    monkeypatch.setattr(sdk_api, "communicate_rest", fake_rest)
    monkeypatch.setattr(sdk_api, "sync_down", lambda _p: None)
    monkeypatch.setattr(ksm_mod, "_ksm_command", lambda: KSMCommand)

    handler = ksm_mod.KsmHandler.__new__(ksm_mod.KsmHandler)
    handler._get_keeper_params = lambda: params
    handler._with_keeper_session_refresh = lambda fn: fn()
    handler._set_app_rows_cache = lambda _rows: None
    handler._in_mc_scope = False
    handler._get_manifest_source = lambda: {}
    handler._ensure_keepercommander_version_for_apply = lambda: None

    outcomes = handler.apply_ksm_plan(Plan("ksm", [change], ["client.named-all"]))
    assert outcomes[0].action == "delete"
    assert [sdk_utils.base64_url_encode(h) for h in removed_client_hashes] == [FULL_CLIENT_ID]
    assert [c.id for c in live_clients] == ["prod-keep"]


# ---------------------------------------------------------------------------
# #10: Enterprise API-key 0-RPC false success on CREATE and DELETE
# ---------------------------------------------------------------------------


def test_sec10_enterprise_api_key_real_sdk_contract_and_postconditions(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from keepercommander.commands import enterprise_api_keys as sdk_keys
    from keepercommander.proto import publicapi_pb2

    params = KeeperParams()
    params.enterprise = {"nodes": [{"node_id": 1}]}
    rpc_calls: list[tuple[str, Any]] = []
    tokens_state: list[Any] = []

    def fake_communicate_rest(_p: Any, rq: Any, endpoint: str, *, rs_type: Any = None) -> Any:
        rpc_calls.append((endpoint, rq))
        if endpoint == "public_api/list_token":
            rs = publicapi_pb2.PublicApiTokenResponseList()
            rs.tokens.extend(tokens_state)
            return rs
        if endpoint == "public_api/generate_token":
            rs = publicapi_pb2.PublicApiTokenResponse(
                enterprise_id=99,
                name=rq.tokenName,
                token="LIVE_API_SECRET_TOKEN_XYZ",  # pragma: allowlist secret
                active=True,
                issuedDate=rq.issuedDate,
                expirationDate=rq.expirationDate,
            )
            tokens_state.append(rs)
            return rs
        if endpoint == "public_api/revoke_token":
            for existing in tokens_state:
                if existing.name == rq.name:
                    existing.active = False
            return publicapi_pb2.RevokeTokenResponse(message="revoked")
        raise AssertionError(f"unexpected endpoint {endpoint}")

    monkeypatch.setattr(sdk_keys.api, "communicate_rest", fake_communicate_rest)
    monkeypatch.setattr(sdk_keys.EnterpriseCommand, "is_msp", staticmethod(lambda _p: False))

    handler = EnterpriseApiKeyHandler(
        get_keeper_params=lambda: params,
        with_keeper_session_refresh=lambda fn: fn(),
        ensure_keepercommander_version_for_apply=lambda: None,
    )

    # 1) BILLING on non-MSP makes 0 RPCs in pinned SDK -> must raise CapabilityError!
    billing_create = Change(
        kind=ChangeKind.CREATE,
        uid_ref="key.billing",
        resource_type="enterprise_api_key",
        title="Billing Key",
        after={
            "name": "Billing Key",
            "roles": [{"name": "BILLING", "action": "read"}],
            "expires": "30d",
        },
    )
    with pytest.raises(CapabilityError, match="no verified token|generate failed"):
        handler.apply_enterprise_api_key_create(billing_create, dry_run=False)
    assert rpc_calls == []

    # 2) Valid SIEM key makes real generate_token RPC with integrations='SIEM:2' and verifies active readback
    siem_create = Change(
        kind=ChangeKind.CREATE,
        uid_ref="key.siem",
        resource_type="enterprise_api_key",
        title="SIEM Key",
        after={
            "name": "SIEM Key",
            "roles": [{"name": "SIEM", "action": "read_write"}],
            "expires": "30d",
        },
    )
    created = handler.apply_enterprise_api_key_create(siem_create, dry_run=False)
    assert created.action == "create"
    assert [ep for ep, _ in rpc_calls] == ["public_api/generate_token", "public_api/list_token"]
    captured = capsys.readouterr()
    assert "LIVE_API_SECRET_TOKEN_XYZ" not in captured.out + captured.err + repr(created)

    # 3) Unsafe revocation: drifted enterprise_id or duplicate key name is refused with 0 revoke RPCs!
    rpc_calls.clear()
    drifted_delete = Change(
        kind=ChangeKind.DELETE,
        uid_ref="key.siem",
        resource_type="enterprise_api_key",
        title="SIEM Key",
        keeper_uid="555",
        before={"name": "SIEM Key", "token_id": "555", "enterprise_id": 888},
    )
    with pytest.raises(CapabilityError, match="drifted"):
        handler.apply_enterprise_api_key_delete(drifted_delete, dry_run=False)
    assert [ep for ep, _ in rpc_calls] == ["public_api/list_token"]

    # 4) Verified revocation revokes by name and verifies key is inactive in postcondition readback
    rpc_calls.clear()
    valid_delete = Change(
        kind=ChangeKind.DELETE,
        uid_ref="key.siem",
        resource_type="enterprise_api_key",
        title="SIEM Key",
        keeper_uid="555",
        before={"name": "SIEM Key", "token_id": "555", "enterprise_id": 99},
    )
    deleted = handler.apply_enterprise_api_key_delete(valid_delete, dry_run=False)
    assert deleted.action == "delete"
    assert [ep for ep, _ in rpc_calls] == [
        "public_api/list_token",
        "public_api/revoke_token",
        "public_api/list_token",
    ]


# ---------------------------------------------------------------------------
# #21: Automator duplicate/same-name adoption & vanished-ID fallback
# ---------------------------------------------------------------------------


def test_sec21_automator_diff_requires_native_id_and_is_order_independent() -> None:
    unpinned = AutomatorManifestV1.model_validate(
        {
            "schema": "keeper-automator.v1",
            "automators": [{"uid_ref": "auto.sso", "name": "SSO Automator", "node_id": 10}],
        }
    )
    row_a = {
        "automator_id": "11",
        "name": "SSO Automator",
        "node_id": 10,
        "enabled": True,
        "skills": [],
    }
    row_b = {
        "automator_id": "22",
        "name": "SSO Automator",
        "node_id": 10,
        "enabled": True,
        "skills": [],
    }

    # Unpinned manifest never adopts a single or duplicate same-named automator
    single = compute_automator_diff(unpinned, live=[row_a])
    assert [c.kind for c in single] == [ChangeKind.CONFLICT]

    order_ab = compute_automator_diff(unpinned, live=[row_a, row_b])
    order_ba = compute_automator_diff(unpinned, live=[row_b, row_a])
    assert [c.kind for c in order_ab] == [ChangeKind.CONFLICT]
    assert [c.kind for c in order_ba] == [ChangeKind.CONFLICT]
    assert order_ab[0].keeper_uid == order_ba[0].keeper_uid is None

    # Pinned automator_id still refuses duplicate live names!
    pinned = AutomatorManifestV1.model_validate(
        {
            "schema": "keeper-automator.v1",
            "automators": [
                {"uid_ref": "auto.sso", "name": "SSO Automator", "node_id": 10, "automator_id": 22}
            ],
        }
    )
    dup_pinned = compute_automator_diff(pinned, live=[row_a, row_b])
    assert [c.kind for c in dup_pinned] == [ChangeKind.CONFLICT]

    # Unique pinned automator_id matches exact ID regardless of row order
    other = {
        "automator_id": "11",
        "name": "Other Automator",
        "node_id": 10,
        "enabled": True,
        "skills": [],
    }
    clean_ab = compute_automator_diff(pinned, live=[other, row_b])
    clean_ba = compute_automator_diff(pinned, live=[row_b, other])
    assert clean_ab[0].kind is ChangeKind.NOOP and clean_ab[0].keeper_uid == "22"
    assert clean_ba[0].kind is ChangeKind.NOOP and clean_ba[0].keeper_uid == "22"


def test_sec21_automator_handler_revalidates_id_and_blocks_vanished_id_name_fallback_against_pinned_sdk(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import keepercommander.commands.enterprise  # noqa: F401 - avoid Commander circular import
    from keepercommander.commands import automator as sdk_auto
    from keepercommander.proto import automator_pb2

    params = KeeperParams()
    params.enterprise = {"nodes": [{"node_id": (1 << 32) | 2, "data": {"displayname": "Root"}}]}
    rest_calls: list[tuple[str, Any]] = []
    # Automator 42 vanished, while automator 99 is literally named "42"!
    bystander = automator_pb2.AutomatorInfo(
        automatorId=99, name="42", nodeId=(1 << 32) | 2, enabled=True
    )

    def fake_rest(_p: Any, rq: Any, endpoint: str, *, rs_type: Any = None) -> Any:
        rest_calls.append((endpoint, rq))
        if endpoint == "automator/automator_get_all_for_enterprise":
            rs = automator_pb2.AdminResponse(success=True)
            rs.automatorInfo.append(bystander)
            return rs
        return automator_pb2.AdminResponse(success=True)

    monkeypatch.setattr(sdk_auto.api, "communicate_rest", fake_rest)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.automator._ensure_enterprise_session_queried",
        lambda _p: None,
    )

    handler = AutomatorHandler(
        get_keeper_params=lambda: params,
        with_keeper_session_refresh=lambda fn: fn(),
        ensure_keepercommander_version_for_apply=lambda: None,
    )

    vanished_delete = Change(
        kind=ChangeKind.DELETE,
        uid_ref="auto.old",
        resource_type="automator",
        title="Old",
        keeper_uid="42",
        before={"automator_id": "42", "name": "Old"},
    )
    with pytest.raises(CapabilityError, match="missing or ambiguous"):
        handler.apply_automator_plan(Plan("auto", [vanished_delete], allow_delete=True))
    assert [ep for ep, _ in rest_calls] == ["automator/automator_get_all_for_enterprise"]

    # DELETE without allow_delete=True is refused before any RPC
    rest_calls.clear()
    with pytest.raises(CapabilityError, match="allow_delete"):
        handler.apply_automator_plan(Plan("auto", [vanished_delete], allow_delete=False))
    assert rest_calls == []
