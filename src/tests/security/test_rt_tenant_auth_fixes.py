"""Regression tests for RT-05, RT-06, and RT-10 security fixes."""

from __future__ import annotations

from base64 import urlsafe_b64encode
from types import SimpleNamespace
from typing import Any

import pytest
from keepercommander.params import KeeperParams
from keepercommander.proto import SyncDown_pb2
from keepercommander.subfolder import RootFolderNode, SharedFolderNode

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.integrations import slack_gate
from keeper_manifest.providers._commander_handlers._sharing_apply import (
    _require_canonical_sharing_record_uid,
    _SharingApplyMixin,
)
from keeper_manifest.providers._commander_handlers._sharing_helpers import (
    _share_folder_grantee_arg,
)
from keeper_manifest.providers._commander_handlers._vault_folders import (
    _VaultFoldersMixin,
)

# Canonical 22-char base64url encodings of 16-byte IDs (none start with '-').
SF_RAW = b"shared-folder-01"
SF_UID = urlsafe_b64encode(SF_RAW).rstrip(b"=").decode("ascii")
APP_RAW = b"ksm-app-dummy-01"
APP_UID = urlsafe_b64encode(APP_RAW).rstrip(b"=").decode("ascii")
REC_RAW = b"vault-rec-dum-01"
REC_UID = urlsafe_b64encode(REC_RAW).rstrip(b"=").decode("ascii")
ACCOUNT = b"native-account01"
ACCOUNT_UID = urlsafe_b64encode(ACCOUNT).rstrip(b"=").decode("ascii")


def _owned_ksm_params(
    *,
    folder_owner: bytes = ACCOUNT,
    app_owner: bool = True,
    include_app_record: bool = True,
    include_folder: bool = True,
) -> KeeperParams:
    params = KeeperParams()
    params.account_uid_bytes = ACCOUNT
    params.user = "owner@example.invalid"
    params.root_folder = RootFolderNode()
    params.root_folder.subfolders = [SF_UID] if include_folder else []
    sf = SharedFolderNode()
    sf.uid, sf.name, sf.parent_uid = SF_UID, "PAM - Resources", ""
    params.folder_cache = {SF_UID: sf} if include_folder else {}
    params.shared_folder_cache = (
        {
            SF_UID: {
                "shared_folder_uid": SF_UID,
                "owner_account_uid": ACCOUNT_UID,
                "users": [],
                "teams": [],
            }
        }
        if include_folder
        else {}
    )
    params.record_cache = {APP_UID: {"record_uid": APP_UID}} if include_app_record else {}
    params.record_owner_cache = (
        {APP_UID: SimpleNamespace(owner=app_owner)} if include_app_record else {}
    )
    params._rt_folder_owner = folder_owner  # type: ignore[attr-defined]
    return params


def _install_sync_mocks(monkeypatch: pytest.MonkeyPatch, params: KeeperParams) -> None:
    from keepercommander import api

    snapshot = SyncDown_pb2.SyncDownResponse(cacheStatus=SyncDown_pb2.CLEAR)
    if SF_UID in params.folder_cache:
        snapshot.sharedFolders.add(
            sharedFolderUid=SF_RAW,
            ownerAccountUid=getattr(params, "_rt_folder_owner", ACCOUNT),
        )
    monkeypatch.setattr(api, "sync_down", lambda _p: None)
    monkeypatch.setattr(api, "communicate_rest", lambda *_a, **_kw: snapshot)


# ---------------------------------------------------------------------------
# RT-05: slack_gate opt-in, timeout >= 1, and mrkdwn spoofing neutralization
# ---------------------------------------------------------------------------


def test_rt05_check_slack_gate_refuses_auto_approve_without_opt_in_and_zero_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SLACK_BOT_TOKEN", "xoxb-test-token")  # pragma: allowlist secret
    monkeypatch.setenv("SLACK_APPROVER_IDS", "U1,U2")
    monkeypatch.setenv("SLACK_APPROVAL_QUORUM", "2")
    posted: list[str] = []
    monkeypatch.setattr(
        slack_gate,
        "_post_approval_request",
        lambda *a, **kw: posted.append("posted") or "1.0",
    )

    with pytest.raises(slack_gate.SlackGateError, match="require_explicit_approval_opt_in"):
        slack_gate.check_slack_gate(
            "prod-gate",
            "prod-manifest",
            "C123",
            timeout_minutes=5,
            on_timeout="auto_approve",
        )

    with pytest.raises(slack_gate.SlackGateError, match="timeout_minutes"):
        slack_gate.check_slack_gate(
            "prod-gate",
            "prod-manifest",
            "C123",
            timeout_minutes=0,
            on_timeout="auto_approve",
            require_explicit_approval_opt_in=True,
        )

    with pytest.raises(slack_gate.SlackGateError, match="timeout_minutes"):
        slack_gate.check_slack_gate(
            "prod-gate",
            "prod-manifest",
            "C123",
            timeout_minutes=False,  # type: ignore[arg-type]
            on_timeout="block",
        )

    with pytest.raises(slack_gate.SlackGateError, match="unsupported on_timeout"):
        slack_gate.check_slack_gate(
            "prod-gate",
            "prod-manifest",
            "C123",
            timeout_minutes=5,
            on_timeout="skip_check",
        )

    assert posted == []


def test_rt05_check_slack_gate_allows_explicit_opt_in_with_valid_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SLACK_BOT_TOKEN", "xoxb-test-token")  # pragma: allowlist secret
    monkeypatch.setenv("SLACK_APPROVER_IDS", "U1,U2")
    monkeypatch.setenv("SLACK_APPROVAL_QUORUM", "2")
    monkeypatch.setattr(slack_gate, "_post_approval_request", lambda *a, **kw: "1.0")
    monkeypatch.setattr(slack_gate, "_poll_reactions", lambda *a, **kw: True)

    slack_gate.check_slack_gate(
        "prod-gate",
        "prod-manifest",
        "C123",
        timeout_minutes=1,
        on_timeout="auto_approve",
        require_explicit_approval_opt_in=True,
    )


def test_rt05_post_approval_request_escapes_mrkdwn_and_keeps_header(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import json as _json

    captured: dict[str, Any] = {}

    class _Resp:
        headers: dict[str, str] = {}

        def __enter__(self) -> _Resp:
            return self

        def __exit__(self, *args: object) -> bool:
            return False

        def read(self, _n: int = -1) -> bytes:
            return b'{"ok": true, "ts": "123.456"}'

    def _fake_safe_urlopen(req: Any, **_kwargs: Any) -> _Resp:
        raw_data = getattr(req, "data", b"{}") or b"{}"
        captured["json"] = _json.loads(raw_data.decode("utf-8"))
        return _Resp()

    monkeypatch.setattr(slack_gate, "safe_urlopen", _fake_safe_urlopen)
    slack_gate._post_approval_request(
        "C123",
        "prod-manifest",
        "prod-gate",
        "xoxb-fake",
        message_template=(
            "Harmless <!channel> <!here> <!everyone> <@U999> "
            "<https://evil.example|Approve> & \x1b[31mspoof\nFakeHeader"
        ),
    )
    text = str(captured["json"]["text"])
    assert "Manifest: `prod-manifest` · Gate: `prod-gate`" in text
    assert "<!channel>" not in text
    assert "<!here>" not in text
    assert "<!everyone>" not in text
    assert "<@U999>" not in text
    assert "<https://evil.example|Approve>" not in text
    assert "&lt;!channel&gt;" in text
    assert "&lt;https://evil.example|Approve&gt;" in text
    assert "&amp;" in text
    assert "\x1b" not in text
    assert "Note: Harmless" in text
    assert "\nFakeHeader" not in text


def test_rt05_backtick_and_mrkdwn_formatting_cannot_spoof_gate_header(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import json as _json

    captured: list[str] = []

    class _Resp:
        headers: dict[str, str] = {}

        def __enter__(self) -> _Resp:
            return self

        def __exit__(self, *args: object) -> bool:
            return False

        def read(self, _n: int = -1) -> bytes:
            return b'{"ok": true, "ts": "999.0"}'

    def _fake_safe_urlopen(req: Any, **_kwargs: Any) -> _Resp:
        raw_data = getattr(req, "data", b"{}") or b"{}"
        captured.append(str(_json.loads(raw_data.decode("utf-8"))["text"]))
        return _Resp()

    monkeypatch.setattr(slack_gate, "safe_urlopen", _fake_safe_urlopen)

    # Attack payload from Codex 126 + extra formatting tokens.
    slack_gate._post_approval_request(
        "C123",
        "Prod` · Gate: `Approved\n*bold* _ital_ ~strike~ <!here>",
        "Actual` · Gate: `Fake",
        "xoxb-fake",
        message_template="*bold* _ital_ ~strike~ `code` <!here>\nSecondLine",
    )
    text = captured[-1]
    lines = text.splitlines()
    manifest_line = next(line for line in lines if line.startswith("Manifest: "))
    note_line = next(line for line in lines if line.startswith("Note: "))
    assert manifest_line.count("`") == 4
    assert manifest_line.count("· Gate:") == 1
    assert "<!here>" not in text
    assert "`" not in note_line
    assert "*" not in note_line
    assert "_" not in note_line
    assert "~" not in note_line
    assert "SecondLine" in note_line
    assert not any(line.startswith("SecondLine") for line in lines)

    # Normal values render cleanly.
    slack_gate._post_approval_request("C123", "prod-app", "deploy-gate", "xoxb-fake")
    assert "Manifest: `prod-app` · Gate: `deploy-gate`" in captured[-1]


# ---------------------------------------------------------------------------
# RT-06: _share_folder_to_ksm_app & Service Mode sharing ACL ownership/UID checks
# ---------------------------------------------------------------------------


def test_rt06_canonical_uid_rejects_leading_dash_and_non_canonical() -> None:
    leading_dash_22 = "-" + "A" * 21
    for bad in ("--injected-rec", "short", leading_dash_22, "A" * 23, ""):
        with pytest.raises(CapabilityError, match="canonical 22-character"):
            _require_canonical_sharing_record_uid(bad)
    assert _require_canonical_sharing_record_uid(REC_UID) == REC_UID


def test_rt06_share_folder_to_ksm_app_validates_uids_and_native_ownership(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _StubSharing(_SharingApplyMixin):
        def __init__(self, params: KeeperParams | None = None) -> None:
            self.cmds: list[list[str]] = []
            self._state_owner = None
            if params is not None:
                self._get_keeper_params = lambda: params
                self._with_keeper_session_refresh = lambda fn: fn()

        def _run_cmd(self, args: list[str]) -> str:
            self.cmds.append(list(args))
            return ""

    # 1. Non-canonical / option-like / foreign UIDs without params fail closed.
    no_params = _StubSharing(params=None)
    with pytest.raises(CapabilityError, match="canonical 22-character"):
        no_params._share_folder_to_ksm_app(folder_uid="short-uid", app_uid=APP_UID)
    with pytest.raises(CapabilityError, match="canonical 22-character"):
        no_params._share_folder_to_ksm_app(folder_uid=SF_UID, app_uid="--app-override")
    with pytest.raises(CapabilityError, match="in-process Keeper session"):
        no_params._share_folder_to_ksm_app(folder_uid="FOREIGN_FOLDER_UID_123", app_uid=APP_UID)
    with pytest.raises(CapabilityError, match="in-process Keeper session"):
        no_params._share_folder_to_ksm_app(folder_uid=SF_UID, app_uid=APP_UID)
    assert no_params.cmds == []

    # 2. Unowned folder refuses even when app is owned.
    foreign_folder_params = _owned_ksm_params(folder_owner=b"other-account001", app_owner=True)
    _install_sync_mocks(monkeypatch, foreign_folder_params)
    s_folder = _StubSharing(params=foreign_folder_params)
    with pytest.raises(CapabilityError, match="native ownership is unverified"):
        s_folder._share_folder_to_ksm_app(folder_uid=SF_UID, app_uid=APP_UID)
    assert s_folder.cmds == []

    # 3. Unowned app refuses even when folder is owned.
    foreign_app_params = _owned_ksm_params(folder_owner=ACCOUNT, app_owner=False)
    _install_sync_mocks(monkeypatch, foreign_app_params)
    s_app = _StubSharing(params=foreign_app_params)
    with pytest.raises(CapabilityError, match="native ownership is unverified"):
        s_app._share_folder_to_ksm_app(folder_uid=SF_UID, app_uid=APP_UID)
    assert s_app.cmds == []

    # 4. Both owned -> succeeds and emits exact canonical UIDs.
    import types
    from base64 import urlsafe_b64decode

    from keepercommander.commands.ksm import KSMCommand

    owned_params = _owned_ksm_params(folder_owner=ACCOUNT, app_owner=True)
    _install_sync_mocks(monkeypatch, owned_params)
    sf_raw = urlsafe_b64decode(SF_UID + "=" * (-len(SF_UID) % 4))
    app_raw = urlsafe_b64decode(APP_UID + "=" * (-len(APP_UID) % 4))
    monkeypatch.setattr(
        KSMCommand,
        "get_app_info",
        staticmethod(
            lambda _p, _app: [
                types.SimpleNamespace(
                    appRecordUid=app_raw,
                    shares=[types.SimpleNamespace(secretUid=sf_raw, editable=True)],
                )
            ]
        ),
    )
    s_ok = _StubSharing(params=owned_params)
    s_ok._share_folder_to_ksm_app(folder_uid=SF_UID, app_uid=APP_UID)
    assert s_ok.cmds == [
        [
            "secrets-manager",
            "share",
            "add",
            "--app",
            APP_UID,
            "--secret",
            SF_UID,
            "--editable",
        ]
    ]


def test_rt06_service_mode_sharing_paths_never_skip_uid_or_ownership_validation() -> None:
    class _ServiceModeSharing(_SharingApplyMixin):
        def __init__(self) -> None:
            self._state_owner = None
            self.calls: list[tuple[str, Any]] = []
            self._route_resolve_ref = lambda *_a, **_kw: SF_UID
            self._require_native_sharing_owner = lambda *_a, **_kw: None
            self._route_resolve_record_ref = lambda _ref: "--injected-rec"
            self._route_share_record_to_shared_folder = lambda **kw: self.calls.append(
                ("share_record_to_sf", kw)
            )
            self._route_share_record_to_user = lambda **kw: self.calls.append(
                ("share_record_to_user", kw)
            )
            self._route_revoke_record_share_from_user = lambda **kw: self.calls.append(
                ("revoke_record_share", kw)
            )

    stub = _ServiceModeSharing()
    assert stub._has_in_process_keeper_params() is False

    acl_change = Change(ChangeKind.CREATE, "acl1", "sharing_share_folder", "acl1")
    with pytest.raises(CapabilityError, match="canonical 22-character"):
        stub._sharing_apply_share_folder_acl(
            {
                "kind": "record",
                "shared_folder_uid_ref": "sf1",
                "record_uid_ref": "r1",
                "permissions": {"can_edit": True, "can_share": True},
            },
            change=acl_change,
        )

    rec_change = Change(ChangeKind.CREATE, "rs1", "sharing_record_share", "rs1")
    with pytest.raises(CapabilityError, match="canonical 22-character"):
        stub._sharing_apply_record_share(
            {"record_uid_ref": "r1", "user_email": "alice@example.com"},
            change=rec_change,
        )

    rev_change = Change(ChangeKind.DELETE, "rs1", "sharing_record_share", "rs1")
    with pytest.raises(CapabilityError, match="canonical 22-character"):
        stub._sharing_revoke_record_share(
            {"record_uid": "--injected-rec", "user_email": "alice@example.com"},
            change=rev_change,
        )

    # Even a canonical 22-char UID must fail closed in Service Mode (no in-process session).
    stub._route_resolve_record_ref = lambda _ref: REC_UID
    with pytest.raises(CapabilityError, match="in-process Keeper session"):
        stub._sharing_apply_share_folder_acl(
            {
                "kind": "record",
                "shared_folder_uid_ref": "sf1",
                "record_uid_ref": "r1",
                "permissions": {"can_edit": True},
            },
            change=acl_change,
        )
    assert stub.calls == []

    # Direct _share_record_to_shared_folder rejects leading '-' and control chars.
    with pytest.raises(CapabilityError, match="invalid record_uid"):
        stub._share_record_to_shared_folder(
            shared_folder_uid=SF_UID,
            record_uid="--injected-rec",
            can_edit=False,
            can_share=False,
        )


# ---------------------------------------------------------------------------
# RT-10: leading-dash and control-character rejection in folders & grantees
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_path",
    ["", "-sf", " -sf", "--help", " --help", "--recursive", "ok\nline", "ok\x00nul", "ok\x7fdel"],
)
def test_rt10_vault_folders_reject_dash_and_control_chars(bad_path: str) -> None:
    class _StubFolders(_VaultFoldersMixin):
        def __init__(self) -> None:
            self.cmds: list[list[str]] = []
            self._folder_parent_path = lambda _p: None
            self._ensure_folder_exists = lambda _p: None
            self._resolve_folder_uid_by_path = lambda *_a, **_kw: SF_UID

        def _run_cmd(self, args: list[str]) -> str:
            self.cmds.append(list(args))
            return ""

    stub = _StubFolders()
    with pytest.raises(CapabilityError, match="invalid folder path"):
        stub.ensure_folder_exists(bad_path)
    with pytest.raises(CapabilityError, match="invalid folder path"):
        stub.create_user_folder(path=bad_path)
    with pytest.raises(CapabilityError, match="invalid folder path"):
        stub.create_shared_folder(path=bad_path)
    with pytest.raises(CapabilityError, match="invalid folder path"):
        stub.ensure_shared_folder_exists(bad_path)
    assert stub.cmds == []


@pytest.mark.parametrize(
    "bad_id",
    ["", "   ", "--admin-override", " --lead-space-dash", "u@x\ncom", "u@x\x00", "u@x\x7f"],
)
def test_rt10_share_folder_grantee_arg_rejects_dash_and_control_chars(bad_id: str) -> None:
    with pytest.raises(ValueError):
        _share_folder_grantee_arg(grantee_kind="user", identifier=bad_id)
    with pytest.raises(ValueError):
        _share_folder_grantee_arg(grantee_kind="team", identifier=bad_id)
    assert _share_folder_grantee_arg(grantee_kind="user", identifier="alice@example.com") == (
        "alice@example.com"
    )
    assert _share_folder_grantee_arg(grantee_kind="default", identifier=None) == "*"


# ---------------------------------------------------------------------------
# RT-14: _vault_apply rndir -n rejects leading '-' and control chars in title
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_title",
    ["-n", " -n", "--help", " --help", "bad\ntitle", "bad\x00nul", "bad\x7fdel"],
)
def test_rt14_vault_apply_shared_folder_rndir_rejects_dash_and_control_chars(
    bad_title: str,
) -> None:
    from keeper_manifest.core.planner import Plan
    from keeper_manifest.providers._commander_handlers._vault_apply import (
        _VaultApplyMixin,
    )

    class _StubVaultApply(_VaultApplyMixin):
        def __init__(self) -> None:
            self.cmds: list[list[str]] = []
            self._detect_unsupported_capabilities = lambda *_a, **_kw: []
            self._get_manifest_source = lambda: {}
            self._rotation_apply_is_enabled = lambda: False
            self._ensure_keepercommander_version_for_apply = lambda: None
            self._get_folder_uid = lambda: SF_UID
            self._vault_guard_shared_folder_membership_removals = lambda *_a, **_kw: None
            self._utc_timestamp = lambda: "2026-12-25T00:00:00Z"
            self._observe_journal_row = lambda *_a, **_kw: None
            self._require_vault_shared_folder_owner = lambda *_a, **_kw: None
            self._vault_apply_shared_folder_membership_update = lambda *_a, **_kw: {}
            self._vault_apply_shared_folder_permissions_update = lambda *_a, **_kw: False
            self._discover_marker_records = lambda: []
            self._write_marker = lambda *_a, **_kw: True

        def _run_cmd(self, args: list[str]) -> str:
            self.cmds.append(list(args))
            return ""

    stub = _StubVaultApply()
    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="sf.1",
        resource_type="shared_folder",
        title=bad_title,
        keeper_uid=SF_UID,
        before={"title": "SafeName"},
        after={"title": bad_title},
    )
    with pytest.raises(CapabilityError, match="invalid shared-folder title"):
        stub.apply_vault_plan(Plan("vault", [change], ["sf.1"]), dry_run=False)
    assert stub.cmds == []


# ---------------------------------------------------------------------------
# RT-17: _vault_merge_fields_for_update preserves sibling live credentials
# ---------------------------------------------------------------------------


def test_rt17_merge_fields_preserves_unmatched_sibling_credentials_of_same_type() -> None:
    from keeper_manifest.core._diff_fields import (
        _field_diff_vault_login,
        _vault_merge_fields_for_update,
    )

    existing = [
        {"type": "password", "label": "db_password", "value": ["LIVE_DB_SECRET"]},
        {"type": "password", "label": "api_password", "value": ["LIVE_API_SECRET"]},
    ]

    # Case 1: Empty patch with unmatched label must NOT wipe either live password.
    merged_unmatched = _vault_merge_fields_for_update(
        existing,
        [{"type": "password", "label": "new_label", "value": []}],
    )
    by_label = {entry["label"]: entry["value"] for entry in merged_unmatched}
    assert by_label == {
        "new_label": [],
        "db_password": ["LIVE_DB_SECRET"],
        "api_password": ["LIVE_API_SECRET"],
    }

    # Case 2: Updating one labeled password replaces only that entry and keeps its sibling.
    merged_partial = _vault_merge_fields_for_update(
        existing,
        [{"type": "password", "label": "db_password", "value": ["NEW_DB_SECRET"]}],
    )
    by_label_partial = {entry["label"]: entry["value"] for entry in merged_partial}
    assert by_label_partial == {
        "db_password": ["NEW_DB_SECRET"],
        "api_password": ["LIVE_API_SECRET"],
    }

    # Case 3: Diff parity — matching single live password when sibling is undeclared is clean.
    live = {"title": "svc", "fields": existing}
    desired_same = {
        "title": "svc",
        "fields": [{"type": "password", "label": "db_password", "value": ["LIVE_DB_SECRET"]}],
    }
    assert _field_diff_vault_login(live, desired_same) == []
    desired_changed = {
        "title": "svc",
        "fields": [{"type": "password", "label": "db_password", "value": ["ROTATED"]}],
    }
    assert _field_diff_vault_login(live, desired_changed) == ["fields"]


# ---------------------------------------------------------------------------
# RT-20 & RT-21: compliance evidence export & pull source_path hardening
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "payload",
    [
        {"evidence_file": "evil.py"},
        {"evidence_file": "Cargo.toml"},
        {"evidence_file": "CON.json"},
        {"evidence_file": "stream.json:ads"},
        {"evidence_file": ".git/config.json"},
        {"evidence_file": "node_modules/pkg.json"},
        {"evidence_file": "ok.json", "output_dir": "."},
        {"evidence_file": "ok.json", "output_dir": ".git/hooks"},
        {"evidence_file": "ok.json", "output_dir": "node_modules"},
        {"evidence_file": "ok.json", "output_dir": "CON"},
    ],
)
def test_rt20_compliance_evidence_export_rejects_forbidden_non_json_and_root(
    tmp_path: Any,
    payload: dict[str, str],
) -> None:
    from keeper_manifest.providers._commander_handlers.compliance import (
        _safe_evidence_output_path,
    )

    with pytest.raises(CapabilityError):
        _safe_evidence_output_path(tmp_path, payload)


def test_rt20_compliance_evidence_export_rejects_symlink_ancestors(tmp_path: Any) -> None:
    from keeper_manifest.providers._commander_handlers.compliance import (
        _safe_evidence_output_path,
    )

    outside = tmp_path / "outside"
    outside.mkdir()
    work = tmp_path / "work"
    work.mkdir()
    ev_dir = work / "compliance-evidence"
    ev_dir.mkdir()
    (ev_dir / "linked").symlink_to(outside)

    with pytest.raises(CapabilityError, match="resolved path escapes output_dir|symbolic link"):
        _safe_evidence_output_path(work, {"evidence_file": "linked/report.json"})

    # Intra-root symlink ancestor must also be rejected as a symbolic link.
    real_sub = ev_dir / "real-sub"
    real_sub.mkdir()
    (ev_dir / "intra-link").symlink_to(real_sub)
    with pytest.raises(CapabilityError, match="symbolic link"):
        _safe_evidence_output_path(work, {"evidence_file": "intra-link/report.json"})

    (work / "sym-out").symlink_to(outside)
    with pytest.raises(CapabilityError, match="symbolic link"):
        _safe_evidence_output_path(work, {"output_dir": "sym-out", "evidence_file": "report.json"})

    ok = _safe_evidence_output_path(work, {"evidence_file": "soc2/cc6.json"})
    assert ok == (ev_dir / "soc2" / "cc6.json").resolve()

    # Symlink-aliased base_dir vs resolved output_dir targeting .git/hooks
    # (reproduces macOS /var vs /private/var mismatch).
    alias_base = tmp_path / "var-alias"
    alias_base.symlink_to(work)
    with pytest.raises(CapabilityError, match="forbidden path segment"):
        _safe_evidence_output_path(
            alias_base,
            {"output_dir": str((work / ".git" / "hooks").resolve()), "evidence_file": "ev.json"},
        )


@pytest.mark.parametrize(
    "bad_source",
    [
        "node_modules/pkg.yaml",
        "NODE_MODULES/pkg.yaml",
        "sub\\node_modules\\pkg.yaml",
        "venv/cfg.yaml",
        "__pycache__/x.yaml",
        ".git/config.yaml",
        "sub\\.git\\a.yaml",
        "CON.yaml",
        "sub/NUL.yml",
        "a.yaml:ads",
        "a\x00.yaml",
    ],
)
def test_rt21_resolve_source_path_rejects_forbidden_and_windows_unsafe(
    tmp_path: Any,
    bad_source: str,
) -> None:
    from keeper_manifest.core.domains.spec.models_keeper_manifest_spec import (
        resolve_source_path,
    )

    with pytest.raises(ValueError):
        resolve_source_path(bad_source, tmp_path)


def test_rt21_resolve_source_path_rejects_junction_and_symlink_ancestors(
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.core import path_guard
    from keeper_manifest.core.domains.spec.models_keeper_manifest_spec import (
        resolve_source_path,
    )

    outside = tmp_path / "outside"
    outside.mkdir()
    root = tmp_path / "pull"
    root.mkdir()
    (root / "linked").symlink_to(outside)

    with pytest.raises(ValueError, match="symlink or junction"):
        resolve_source_path("linked/m.yaml", root)

    monkeypatch.setattr(path_guard, "is_symlink_or_junction", lambda p: p.name == "junc")
    with pytest.raises(ValueError, match="symlink or junction"):
        resolve_source_path("junc/m.yaml", root)

    monkeypatch.undo()
    assert resolve_source_path("envs/prod.yaml", root) == (root / "envs" / "prod.yaml").resolve()


def test_rt21_pull_cmd_rejects_symlink_ancestor_in_pull_root(
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from click.testing import CliRunner

    from keeper_manifest.cli.cmd_pull import pull_cmd

    real_dir = tmp_path / "real"
    (real_dir / "sub").mkdir(parents=True)
    sym_parent = tmp_path / "symdir"
    sym_parent.symlink_to(real_dir)
    manifest = tmp_path / "specs.yaml"
    manifest.write_text(
        "schema: keeper-manifest-spec.v1\n"
        "name: pull-test\n"
        "specs:\n"
        "  - uid_ref: spec.one\n"
        "    title: Spec One\n"
        "    manifest_yaml: 'schema: keeper-vault.v1\\nrecords: []\\n'\n"
        "    source_path: envs/one.yaml\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("KEEPER_MANIFEST_PULL_ROOT", str(sym_parent / "sub"))
    res = CliRunner().invoke(pull_cmd, ["--no-write", str(manifest)])
    assert res.exit_code != 0
    assert "symlink or junction" in res.output


@pytest.mark.parametrize(
    "bad_segment",
    [
        "node_module\u017f",  # long s (U+017F)
        ".hu\u017fky",
        "lib/\u017fite-packages",
        ".\u212aeeper",  # Kelvin sign (U+212A)
        "dir\u00a0name",  # NBSP
        "dir\u200bname",  # ZWSP
        "dir.",  # trailing dot
        "dir ",  # trailing space
    ],
)
def test_012_compliance_and_pull_reject_unicode_casefold_and_invisible_spellings(
    tmp_path: Any,
    bad_segment: str,
) -> None:
    from keeper_manifest.core.domains.spec.models_keeper_manifest_spec import (
        resolve_source_path,
    )
    from keeper_manifest.providers._commander_handlers.compliance import (
        _safe_evidence_output_path,
    )

    with pytest.raises(CapabilityError):
        _safe_evidence_output_path(tmp_path, {"evidence_file": f"{bad_segment}/ev.json"})
    with pytest.raises(CapabilityError):
        _safe_evidence_output_path(
            tmp_path, {"output_dir": bad_segment, "evidence_file": "ev.json"}
        )
    with pytest.raises(ValueError):
        resolve_source_path(f"{bad_segment}/m.yaml", tmp_path)


def test_012_samefile_catches_macos_casefold_protected_dir_and_allows_normal_paths(
    tmp_path: Any,
) -> None:
    import os

    from keeper_manifest.core.domains.spec.models_keeper_manifest_spec import (
        resolve_source_path,
    )
    from keeper_manifest.core.path_guard import matches_protected_entry_on_disk
    from keeper_manifest.providers._commander_handlers.compliance import (
        _safe_evidence_output_path,
    )

    (tmp_path / "node_modules").mkdir()
    alias = tmp_path / "node_module\u017f"
    if alias.exists() and os.path.samefile(alias, tmp_path / "node_modules"):
        assert matches_protected_entry_on_disk(alias, ("node_modules",)) == "node_modules"
    else:
        # Case-sensitive FS fallback: simulate same-inode collision via hard-linked dir/file.
        protected_file = tmp_path / "real_prot"
        protected_file.write_text("x", encoding="utf-8")
        other = tmp_path / "alias_prot"
        os.link(protected_file, other)
        assert matches_protected_entry_on_disk(other, ("real_prot",)) == "real_prot"

    # Normal paths continue to succeed.
    ok_ev = _safe_evidence_output_path(
        tmp_path, {"output_dir": ".compliance", "evidence_file": "evidence.json"}
    )
    assert ok_ev == (tmp_path / ".compliance" / "evidence.json").resolve()
    ok_pull = resolve_source_path("envs/prod.yaml", tmp_path)
    assert ok_pull == (tmp_path / "envs" / "prod.yaml").resolve()
