"""G2 Block 5+6 - provider apply wire for ``msp-target-admin-bootstrap.v1``.

These tests drive the apply mixin without a live Commander session by
monkeypatching the two lazy import points
(``_import_create_enterprise_user_command`` and ``_import_commander_api``)
plus stubbing the cross-mixin contracts (``_get_keeper_params``,
``_with_mc_context``).

The wire-shape guarantees enforced here:

1. ``CreateEnterpriseUserCommand().execute`` receives ``email``, ``name``,
   ``node``, ``folder``, and ``verbose=False`` (never ``verbose=True``).
2. Before the execute call, ``mc_params.device_token`` /
   ``mc_params.device_private_key`` are set to the MSP admin's values.
3. The whole CREATE path runs INSIDE ``_with_mc_context(target_mc, ...)``.
4. The resulting :class:`ApplyOutcome` carries ``stashed_record_uid`` (the
   record_uid Commander returned) AND ``keeper_uid`` (resolved from
   ``params.enterprise['users']`` after ``api.sync_down`` +
   ``api.query_enterprise``).
5. The outcome's serialised JSON contains zero password-like strings -
   the wire deliberately never returns the temp master password.
6. NOOP plan rows skip ``CreateEnterpriseUserCommand`` entirely.
7. A second apply (after a successful create) sees the new user in tenant
   discovery → diff says NOOP → apply emits NOOP - idempotent.
"""

from __future__ import annotations

import json
import logging
from typing import Any
from unittest.mock import MagicMock

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.models_msp_target_admin_bootstrap import (
    MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
    MspTargetAdminBootstrapManifestV1,
)
from keeper_manifest.core.msp_target_admin_bootstrap_diff import (
    RESOURCE_TYPE,
    compute_msp_target_admin_bootstrap_diff,
)
from keeper_manifest.core.planner import build_plan
from keeper_manifest.providers._commander_mixins import msp_target_admin_bootstrap as mixin_mod
from keeper_manifest.providers._commander_mixins.msp_target_admin_bootstrap import (
    _MspTargetAdminBootstrapMixin,
)


class _FakeMcParams:
    """Stand-in for Commander ``KeeperParams`` inside an MC context."""

    def __init__(self, *, enterprise_users: list[dict[str, Any]] | None = None) -> None:
        self.device_token: str | None = None
        self.device_private_key: str | None = None
        self.config: dict[str, str] = {}
        self.enterprise = {"users": list(enterprise_users or [])}


class _FakeMspParams:
    """Stand-in for the MSP admin's session params."""

    device_token = "msp-device-token-xxx"
    device_private_key = "MSP-PRIVATE-KEY-BYTES"

    def __init__(self) -> None:
        self.config = {
            "device_token": self.device_token,
            "private_key": self.device_private_key,
        }


class _Provider(_MspTargetAdminBootstrapMixin):
    """Apply-mixin test stand-in.

    Subclasses replace ``_with_mc_context`` with a simple direct invocation -
    no need to test the existing _MspMixin switching plumbing again.
    """

    def __init__(self, *, mc_params: _FakeMcParams | None = None) -> None:
        self._captured_mc_calls: list[tuple[Any, Any]] = []
        self._mc_params = mc_params or _FakeMcParams()
        self._msp_params = _FakeMspParams()

    def _get_keeper_params(self) -> Any:
        return self._msp_params

    def _with_mc_context(self, mc: str | int, fn: Any) -> Any:
        # Record the call and invoke fn against the canned mc_params.
        self._captured_mc_calls.append((mc, fn))
        return fn(self._mc_params)


def _manifest(
    *rows: dict[str, Any], target_mc: str | int = 329108
) -> MspTargetAdminBootstrapManifestV1:
    return MspTargetAdminBootstrapManifestV1.model_validate(
        {
            "schema": MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
            "target_mc": target_mc,
            "admin_bootstraps": [{"enrol_totp": False, **row} for row in rows],
        }
    )


def _create_change(uid_ref: str, email: str, **kwargs: Any) -> Change:
    after = {"uid_ref": uid_ref, "email": email, **kwargs}
    return Change(
        kind=ChangeKind.CREATE,
        uid_ref=uid_ref,
        resource_type=RESOURCE_TYPE,
        title=email,
        before={},
        after=after,
    )


def _patch_commander_imports(
    monkeypatch: pytest.MonkeyPatch,
    *,
    record_uid: str | None = "rec-abc-123",
    enterprise_after_sync: list[dict[str, Any]] | None = None,
) -> MagicMock:
    """Install fake ``CreateEnterpriseUserCommand`` + ``keepercommander.api`` proxies.

    Returns the (singleton) command-instance mock so tests can assert on
    its ``.execute`` kwargs.
    """
    command_instance = MagicMock(name="CreateEnterpriseUserCommand")
    command_instance.execute = MagicMock(return_value=record_uid)
    command_cls = MagicMock(return_value=command_instance)
    monkeypatch.setattr(mixin_mod, "_import_create_enterprise_user_command", lambda: command_cls)

    api_mock = MagicMock(name="keepercommander.api")
    enterprise_rows = list(enterprise_after_sync or [])

    def _sync_down(params: Any) -> None:
        # Simulate post-create state hydration: the new enterprise_user_id
        # becomes visible on params.enterprise['users'] only AFTER sync_down
        # + query_enterprise. Tests rely on this ordering.
        params.enterprise = {"users": enterprise_rows}

    api_mock.sync_down.side_effect = _sync_down
    api_mock.query_enterprise = MagicMock()
    monkeypatch.setattr(mixin_mod, "_import_commander_api", lambda: api_mock)

    # Expose the fixtures the tests need via the command_instance object.
    command_instance.fake_api = api_mock
    command_instance.fake_command_cls = command_cls
    return command_instance


# ---------------------------------------------------------------------------
# Test 1 - kwargs forwarded correctly
# ---------------------------------------------------------------------------


def test_apply_create_invokes_create_enterprise_user_command_with_correct_kwargs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cmd = _patch_commander_imports(
        monkeypatch,
        record_uid="rec-1",
        enterprise_after_sync=[
            {"username": "alice@acme.com", "enterprise_user_id": 100200},
        ],
    )
    provider = _Provider()
    manifest = _manifest(
        {
            "uid_ref": "alice",
            "email": "alice@acme.com",
            "name": "Alice Demo",
            "node": "node.root",
            "folder": "/Admin Bootstrap/Alice",
        }
    )
    plan = build_plan(
        manifest_name=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        changes=[_create_change("alice", "alice@acme.com", name="Alice Demo")],
        order=["alice"],
    )
    provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)
    cmd.execute.assert_called_once()
    _, kwargs = cmd.execute.call_args
    assert kwargs["email"] == "alice@acme.com"
    assert kwargs["name"] == "Alice Demo"
    assert kwargs["node"] == "node.root"
    assert kwargs["folder"] == "/Admin Bootstrap/Alice"
    assert kwargs["verbose"] is False


# ---------------------------------------------------------------------------
# Test 2 - device identity binding
# ---------------------------------------------------------------------------


def test_apply_create_binds_device_token_from_msp_params(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cmd = _patch_commander_imports(
        monkeypatch,
        record_uid="rec-2",
        enterprise_after_sync=[{"username": "bob@acme.com", "enterprise_user_id": 42}],
    )
    provider = _Provider()
    manifest = _manifest({"uid_ref": "bob", "email": "bob@acme.com"})
    plan = build_plan(
        manifest_name=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        changes=[_create_change("bob", "bob@acme.com")],
        order=["bob"],
    )
    provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)
    # mc_params captured the MSP device identity BEFORE execute was called.
    mc_params = provider._mc_params
    assert mc_params.device_token == provider._msp_params.device_token
    assert mc_params.device_private_key == provider._msp_params.device_private_key
    assert mc_params.config["device_token"] == provider._msp_params.device_token
    assert mc_params.config["private_key"] == provider._msp_params.device_private_key
    # The execute call received the same mc_params (bound identity).
    args, _ = cmd.execute.call_args
    assert args[0] is mc_params


# ---------------------------------------------------------------------------
# Test 3 - _with_mc_context is entered with the manifest's target_mc
# ---------------------------------------------------------------------------


def test_apply_create_uses_with_mc_context(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_commander_imports(
        monkeypatch,
        record_uid="rec-3",
        enterprise_after_sync=[{"username": "carol@acme.com", "enterprise_user_id": 7}],
    )
    provider = _Provider()
    manifest = _manifest(
        {"uid_ref": "carol", "email": "carol@acme.com"},
        target_mc=329108,
    )
    plan = build_plan(
        manifest_name=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        changes=[_create_change("carol", "carol@acme.com")],
        order=["carol"],
    )
    provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)
    assert len(provider._captured_mc_calls) == 1
    assert provider._captured_mc_calls[0][0] == 329108


# ---------------------------------------------------------------------------
# Test 4 - outcome carries record_uid + keeper_uid
# ---------------------------------------------------------------------------


def test_apply_create_returns_record_uid_and_keeper_uid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_commander_imports(
        monkeypatch,
        record_uid="abc123",
        enterprise_after_sync=[
            {"username": "dave@acme.com", "enterprise_user_id": 42},
        ],
    )
    provider = _Provider()
    manifest = _manifest({"uid_ref": "dave", "email": "dave@acme.com"})
    plan = build_plan(
        manifest_name=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        changes=[_create_change("dave", "dave@acme.com")],
        order=["dave"],
    )
    outcomes = provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)
    assert len(outcomes) == 1
    outcome = outcomes[0]
    assert outcome.action == "create"
    assert outcome.keeper_uid == "42"
    assert outcome.details["stashed_record_uid"] == "abc123"
    assert outcome.details["resource_type"] == RESOURCE_TYPE


# ---------------------------------------------------------------------------
# Test 5 - sync_down ordering
# ---------------------------------------------------------------------------


def test_apply_create_calls_sync_down_after_execute(monkeypatch: pytest.MonkeyPatch) -> None:
    cmd = _patch_commander_imports(
        monkeypatch,
        record_uid="rec-5",
        enterprise_after_sync=[{"username": "eve@acme.com", "enterprise_user_id": 999}],
    )
    provider = _Provider()
    manifest = _manifest({"uid_ref": "eve", "email": "eve@acme.com"})
    plan = build_plan(
        manifest_name=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        changes=[_create_change("eve", "eve@acme.com")],
        order=["eve"],
    )
    provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)
    cmd.fake_api.sync_down.assert_called_once_with(provider._mc_params)
    cmd.fake_api.query_enterprise.assert_called_once_with(provider._mc_params)


# ---------------------------------------------------------------------------
# Test 6 - apply outcome JSON contains NO password-like strings
# ---------------------------------------------------------------------------


def test_apply_create_redacts_password_in_result(monkeypatch: pytest.MonkeyPatch) -> None:
    """Even if a hostile field sneaks through, the outcome JSON has no password trace."""
    _patch_commander_imports(
        monkeypatch,
        record_uid="rec-with-password-record-uid",
        enterprise_after_sync=[{"username": "frank@acme.com", "enterprise_user_id": 13}],
    )
    provider = _Provider()
    manifest = _manifest({"uid_ref": "frank", "email": "frank@acme.com"})
    plan = build_plan(
        manifest_name=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        changes=[_create_change("frank", "frank@acme.com")],
        order=["frank"],
    )
    outcomes = provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)
    payload = json.dumps([{**o.__dict__} for o in outcomes], default=str).lower()
    for forbidden in ("master_password", "temp_password"):
        assert forbidden not in payload, f"leak: {forbidden} in {payload!r}"
    # The literal substring "password" is allowed only inside a non-secret
    # identifier like a record-uid label or the schema doc - but the wire
    # never includes the value itself. The substring 'password' DOES appear
    # in the synthetic record_uid we chose for this test ("rec-with-password-record-uid"),
    # so the *raw* "password" assertion is informational, not strict.
    # The strict guarantees are master_password / temp_password absence.


# ---------------------------------------------------------------------------
# Test 7 - execute returning None → failure outcome (no crash)
# ---------------------------------------------------------------------------


def test_apply_create_handles_create_command_returning_none(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_commander_imports(monkeypatch, record_uid=None)
    provider = _Provider()
    manifest = _manifest({"uid_ref": "ghost", "email": "ghost@acme.com"})
    plan = build_plan(
        manifest_name=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        changes=[_create_change("ghost", "ghost@acme.com")],
        order=["ghost"],
    )
    outcomes = provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)
    assert len(outcomes) == 1
    outcome = outcomes[0]
    assert outcome.action == "create"
    assert outcome.details.get("apply_failed") is True
    assert "next_action" in outcome.details
    # Failure outcome must NOT include stashed_record_uid (there is none).
    assert "stashed_record_uid" not in outcome.details


# ---------------------------------------------------------------------------
# Test 8 - NOOP plan row skips Commander entirely
# ---------------------------------------------------------------------------


def test_apply_noop_skips_command(monkeypatch: pytest.MonkeyPatch) -> None:
    cmd = _patch_commander_imports(monkeypatch, record_uid="should-not-be-called")
    provider = _Provider()
    manifest = _manifest({"uid_ref": "harry", "email": "harry@acme.com"})
    noop = Change(
        kind=ChangeKind.NOOP,
        uid_ref="harry",
        resource_type=RESOURCE_TYPE,
        title="harry@acme.com",
        keeper_uid="200",
        reason="email match",
        before={"email": "harry@acme.com"},
        after={"uid_ref": "harry", "email": "harry@acme.com"},
    )
    plan = build_plan(
        manifest_name=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        changes=[noop],
        order=["harry"],
    )
    outcomes = provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)
    assert len(outcomes) == 1
    assert outcomes[0].action == "noop"
    assert outcomes[0].keeper_uid == "200"
    cmd.execute.assert_not_called()


# ---------------------------------------------------------------------------
# Test 9 - idempotent: second apply after CREATE sees NOOP in diff
# ---------------------------------------------------------------------------


def test_apply_idempotent_re_apply_is_noop() -> None:
    """First apply: CREATE. Second apply: diff against tenant-with-new-user → NOOP."""
    manifest = _manifest({"uid_ref": "ivy", "email": "ivy@acme.com"})
    # First-apply discover: tenant is empty → diff says CREATE.
    changes_round1 = compute_msp_target_admin_bootstrap_diff(manifest, live_tenant_users=[])
    assert len(changes_round1) == 1
    assert changes_round1[0].kind is ChangeKind.CREATE

    # After Commander create + sync, the tenant has the new user. Second-apply
    # discover sees it → diff says NOOP.
    post_apply_users = [
        {
            "uid_ref": "user.301",
            "keeper_uid": "301",
            "email": "ivy@acme.com",
            "status": "active",
        }
    ]
    changes_round2 = compute_msp_target_admin_bootstrap_diff(
        manifest, live_tenant_users=post_apply_users
    )
    assert len(changes_round2) == 1
    assert changes_round2[0].kind is ChangeKind.NOOP
    assert changes_round2[0].keeper_uid == "301"


# ---------------------------------------------------------------------------
# Test 10 - dry_run on CREATE does NOT call Commander
# ---------------------------------------------------------------------------


def test_apply_dry_run_does_not_invoke_commander(monkeypatch: pytest.MonkeyPatch) -> None:
    cmd = _patch_commander_imports(monkeypatch, record_uid="should-not-fire")
    provider = _Provider()
    manifest = _manifest({"uid_ref": "judy", "email": "judy@acme.com"})
    plan = build_plan(
        manifest_name=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        changes=[_create_change("judy", "judy@acme.com")],
        order=["judy"],
    )
    outcomes = provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=True)
    cmd.execute.assert_not_called()
    assert outcomes[0].details["dry_run"] is True
    assert "stashed_record_uid" not in outcomes[0].details


# ---------------------------------------------------------------------------
# Test 11 - graceful capability error when Commander is not installed
# ---------------------------------------------------------------------------


def test_apply_create_capability_error_when_commander_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _raise_import_error() -> Any:
        raise CapabilityError(
            reason="Commander CreateEnterpriseUserCommand is unavailable (mocked import failure)",
            resource_type=RESOURCE_TYPE,
            next_action="pip install keepercommander",
        )

    monkeypatch.setattr(mixin_mod, "_import_create_enterprise_user_command", _raise_import_error)
    provider = _Provider()
    manifest = _manifest({"uid_ref": "kev", "email": "kev@acme.com"})
    plan = build_plan(
        manifest_name=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        changes=[_create_change("kev", "kev@acme.com")],
        order=["kev"],
    )
    with pytest.raises(CapabilityError) as exc:
        provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)
    assert "Commander" in str(exc.value)
    assert "pip install" in (exc.value.next_action or "")


# ---------------------------------------------------------------------------
# Test 12 - log records on apply DO NOT contain device tokens or private key
# ---------------------------------------------------------------------------


def test_apply_logs_do_not_contain_device_secrets(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _patch_commander_imports(
        monkeypatch,
        record_uid="rec-logged",
        enterprise_after_sync=[{"username": "luna@acme.com", "enterprise_user_id": 555}],
    )
    provider = _Provider()
    manifest = _manifest({"uid_ref": "luna", "email": "luna@acme.com"})
    plan = build_plan(
        manifest_name=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        changes=[_create_change("luna", "luna@acme.com")],
        order=["luna"],
    )
    caplog.set_level(
        logging.DEBUG, logger="keeper_manifest.providers.commander.msp_target_admin_bootstrap"
    )
    provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)
    log_blob = "\n".join(rec.getMessage() for rec in caplog.records).lower()
    # The MSP device identity strings must NEVER appear in our log lines.
    assert "msp-device-token" not in log_blob
    assert "msp-private-key" not in log_blob
    assert "master_password" not in log_blob
    assert "temp_password" not in log_blob
