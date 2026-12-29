"""Provider tests for the Y₂.2 role-attach wire on ``msp-target-admin-bootstrap.v1``.

Closes the placeholder block at
``msp_target_admin_bootstrap.py:437-442`` ("admin flag recognized but role-
attach wire is a follow-up"). The wire now invokes
:class:`keepercommander.commands.enterprise.EnterpriseUserCommand` with
``email=[<email>], add_role=["Keeper Administrator"], force=True`` immediately
after a successful ``CreateEnterpriseUserCommand`` call, *inside the MC
context manager* so the role lookup runs against ``mc_params.enterprise``.

Contract pinned by these tests:

1. ``admin: True`` (default) → "Keeper Administrator" is attached after
   the user CREATE; outcome ``details.role_attached`` lists the attached
   role name(s).
2. ``admin: False`` → no role-attach call; outcome ``details.role_attached``
   is an empty list (always present so downstream readers can rely on the key).
3. ``admin: True`` but the role does not exist in
   ``mc_params.enterprise['roles']`` → WARN log; outcome carries
   ``role_attach_skipped_no_admin_role=True`` so the operator sees the gap.
4. The role-attach call uses the SAME ``mc_params`` that owned the user
   create - ie, MC context is preserved.
5. EnterpriseUserCommand.execute raising → user CREATE persists; outcome
   carries ``role_attach_failed=True`` plus a ``next_action`` hint pointing
   the operator at the manual ``enterprise-user --add-role`` command. **The
   user is not rolled back** - the bootstrap CREATE succeeded.
6. NOOP plan row (existing user) → no role-attach attempt at all (idempotent
   re-apply).
"""

from __future__ import annotations

import logging
from typing import Any
from unittest.mock import MagicMock

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.models_msp_target_admin_bootstrap import (
    MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
    MspTargetAdminBootstrapManifestV1,
)
from keeper_manifest.core.msp_target_admin_bootstrap_diff import RESOURCE_TYPE
from keeper_manifest.core.planner import build_plan
from keeper_manifest.providers._commander_mixins import msp_target_admin_bootstrap as mixin_mod
from keeper_manifest.providers._commander_mixins.msp_target_admin_bootstrap import (
    _MspTargetAdminBootstrapMixin,
)

# ---------------------------------------------------------------------------
# Fakes - share the same surface as the existing TOTP provider tests
# ---------------------------------------------------------------------------


class _FakeMcParams:
    def __init__(
        self,
        *,
        users: list[dict[str, Any]] | None = None,
        roles: list[dict[str, Any]] | None = None,
        record_cache: dict[str, dict[str, Any]] | None = None,
    ) -> None:
        self.device_token: str | None = None
        self.device_private_key: str | None = None
        self.config: dict[str, str] = {}
        self.enterprise = {
            "users": list(users or []),
            "roles": list(roles or []),
        }
        self.record_cache: dict[str, dict[str, Any]] = dict(record_cache or {})


class _FakeMspParams:
    device_token = "msp-device-token-xxx"
    device_private_key = "MSP-PRIVATE-KEY-BYTES"

    def __init__(self) -> None:
        self.config = {
            "device_token": self.device_token,
            "private_key": self.device_private_key,
        }


class _FakeTypedField:
    def __init__(self, type_name: str, value: Any) -> None:
        self.type = type_name
        self.value = value if isinstance(value, list) else [value]

    @classmethod
    def new_field(cls, type_name: str, value: Any, label: str | None = None) -> _FakeTypedField:
        f = cls(type_name, value)
        f.label = label
        return f


class _FakeRecord:
    def __init__(self, record_uid: str, fields: list[_FakeTypedField] | None = None) -> None:
        self.record_uid = record_uid
        self.fields: list[_FakeTypedField] = list(fields or [])
        self.custom: list[_FakeTypedField] = []


class _Provider(_MspTargetAdminBootstrapMixin):
    def __init__(self, *, mc_params: _FakeMcParams | None = None) -> None:
        self._captured_mc_calls: list[tuple[Any, Any]] = []
        self._mc_params = mc_params or _FakeMcParams()
        self._msp_params = _FakeMspParams()

    def _get_keeper_params(self) -> Any:
        return self._msp_params

    def _with_mc_context(self, mc: str | int, fn: Any) -> Any:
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


def _noop_change(uid_ref: str, email: str, *, keeper_uid: str) -> Change:
    return Change(
        kind=ChangeKind.NOOP,
        uid_ref=uid_ref,
        resource_type=RESOURCE_TYPE,
        title=email,
        keeper_uid=keeper_uid,
        before={"email": email, "keeper_uid": keeper_uid},
        after={"uid_ref": uid_ref, "email": email},
    )


def _patch_commander(
    monkeypatch: pytest.MonkeyPatch,
    *,
    record_uid: str = "rec-roles-1",
    enterprise_after_sync: list[dict[str, Any]] | None = None,
    fake_record: _FakeRecord | None = None,
    pyotp_secret: str = "ABCD1234EFGH5678",
    enterprise_user_command_side_effect: Any = None,
) -> dict[str, Any]:
    """Install fakes for the lazy-imported Commander surfaces the apply uses."""
    command_instance = MagicMock(name="CreateEnterpriseUserCommand")
    command_instance.execute = MagicMock(return_value=record_uid)
    command_cls = MagicMock(return_value=command_instance)
    monkeypatch.setattr(mixin_mod, "_import_create_enterprise_user_command", lambda: command_cls)

    api_mock = MagicMock(name="keepercommander.api")
    enterprise_rows = list(enterprise_after_sync or [])
    captured_roles = list((fake_record and []) or [])

    def _sync_down(params: Any) -> None:
        params.enterprise["users"] = list(enterprise_rows)
        if record_uid and not getattr(params, "record_cache", None):
            params.record_cache = {}
        if record_uid:
            params.record_cache[record_uid] = {"record_uid": record_uid}

    api_mock.sync_down.side_effect = _sync_down
    api_mock.query_enterprise = MagicMock()
    monkeypatch.setattr(mixin_mod, "_import_commander_api", lambda: api_mock)

    vault_mock = MagicMock(name="keepercommander.vault")
    vault_mock.TypedField = _FakeTypedField
    record_holder = {"record": fake_record or _FakeRecord(record_uid)}
    vault_mock.KeeperRecord.load = MagicMock(
        side_effect=lambda params, uid: record_holder["record"]
    )
    monkeypatch.setattr(mixin_mod, "_import_commander_vault", lambda: vault_mock)

    rm_mock = MagicMock(name="keepercommander.record_management")
    monkeypatch.setattr(mixin_mod, "_import_commander_record_management", lambda: rm_mock)

    pyotp_mock = MagicMock(name="pyotp")
    pyotp_mock.random_base32 = MagicMock(return_value=pyotp_secret)
    monkeypatch.setattr(mixin_mod, "_import_pyotp", lambda: pyotp_mock)

    # NEW for Phase A.4 - EnterpriseUserCommand fake
    eu_command_instance = MagicMock(name="EnterpriseUserCommand")
    if enterprise_user_command_side_effect is not None:
        eu_command_instance.execute = MagicMock(side_effect=enterprise_user_command_side_effect)
    else:
        eu_command_instance.execute = MagicMock(return_value=None)
    eu_command_cls = MagicMock(return_value=eu_command_instance)
    monkeypatch.setattr(
        mixin_mod, "_import_enterprise_user_command", lambda: eu_command_cls, raising=False
    )

    return {
        "command_instance": command_instance,
        "command_cls": command_cls,
        "api": api_mock,
        "vault": vault_mock,
        "record_management": rm_mock,
        "pyotp": pyotp_mock,
        "record_holder": record_holder,
        "captured_roles": captured_roles,
        "enterprise_user_command_instance": eu_command_instance,
        "enterprise_user_command_cls": eu_command_cls,
    }


_KEEPER_ADMIN_ROLE = {
    "role_id": 12345,
    "data": {"displayname": "Keeper Administrator"},
}


# ---------------------------------------------------------------------------
# Test 1 - Happy path
# ---------------------------------------------------------------------------


def test_admin_true_attaches_keeper_administrator(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """admin: True (default) → role attach happens; outcome carries the role name."""
    fakes = _patch_commander(
        monkeypatch,
        record_uid="rec-admin-1",
        enterprise_after_sync=[{"username": "luna@acme.com", "enterprise_user_id": 1}],
    )
    mc = _FakeMcParams(roles=[_KEEPER_ADMIN_ROLE])
    mc.enterprise["role_users"] = [{"enterprise_user_id": 1, "role_id": 12345}]
    provider = _Provider(mc_params=mc)
    manifest = _manifest({"uid_ref": "luna", "email": "luna@acme.com"})  # admin defaults True
    plan = build_plan(
        manifest_name=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        changes=[_create_change("luna", "luna@acme.com")],
        order=["luna"],
    )
    outcomes = provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)

    assert len(outcomes) == 1
    details = outcomes[0].details
    assert details["role_attached"] == ["12345"]
    assert details.get("role_attach_skipped_no_admin_role") is not True
    fakes["enterprise_user_command_instance"].execute.assert_called_once()
    call_kwargs = fakes["enterprise_user_command_instance"].execute.call_args.kwargs
    # Exact verified native role_id passed to Commander add_role.
    assert call_kwargs.get("email") == ["luna@acme.com"]
    assert call_kwargs.get("add_role") == ["12345"]
    assert call_kwargs.get("force") is True


# ---------------------------------------------------------------------------
# Test 2 - admin: False skips role attach
# ---------------------------------------------------------------------------


def test_admin_false_skips_role_attach(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """admin: False → no EnterpriseUserCommand invocation, role_attached: []."""
    fakes = _patch_commander(
        monkeypatch,
        record_uid="rec-noadmin-1",
        enterprise_after_sync=[{"username": "olive@acme.com", "enterprise_user_id": 2}],
    )
    mc = _FakeMcParams(roles=[_KEEPER_ADMIN_ROLE])
    provider = _Provider(mc_params=mc)
    manifest = _manifest({"uid_ref": "olive", "email": "olive@acme.com", "admin": False})
    plan = build_plan(
        manifest_name=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        changes=[_create_change("olive", "olive@acme.com")],
        order=["olive"],
    )
    outcomes = provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)

    assert outcomes[0].details.get("role_attached") == []
    fakes["enterprise_user_command_instance"].execute.assert_not_called()


# ---------------------------------------------------------------------------
# Test 3 - Keeper Administrator role missing in MC
# ---------------------------------------------------------------------------


def test_admin_true_role_missing_logs_warn_and_marks_outcome(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """No 'Keeper Administrator' role in mc_params.enterprise['roles'] → WARN log,
    outcome carries role_attach_skipped_no_admin_role=True."""
    fakes = _patch_commander(
        monkeypatch,
        record_uid="rec-norole-1",
        enterprise_after_sync=[{"username": "rita@acme.com", "enterprise_user_id": 3}],
    )
    mc = _FakeMcParams(roles=[])  # no roles available at all
    provider = _Provider(mc_params=mc)
    manifest = _manifest({"uid_ref": "rita", "email": "rita@acme.com"})
    plan = build_plan(
        manifest_name=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        changes=[_create_change("rita", "rita@acme.com")],
        order=["rita"],
    )
    with caplog.at_level(logging.WARNING, logger=mixin_mod.LOGGER.name):
        outcomes = provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)

    details = outcomes[0].details
    assert details.get("role_attach_skipped_no_admin_role") is True
    assert details.get("role_attached") == []
    fakes["enterprise_user_command_instance"].execute.assert_not_called()
    assert any(
        "keeper administrator" in r.getMessage().lower() and "role" in r.getMessage().lower()
        for r in caplog.records
    )


# ---------------------------------------------------------------------------
# Test 4 - Role attach uses the same MC context (mc_params identity preserved)
# ---------------------------------------------------------------------------


def test_role_attach_uses_same_mc_params_as_user_create(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The role-attach EnterpriseUserCommand.execute must be passed the MC
    params that owned the user CREATE - not the MSP-parent params, not a
    re-derived params object - so the role lookup runs in MC scope."""
    fakes = _patch_commander(
        monkeypatch,
        record_uid="rec-ctx-1",
        enterprise_after_sync=[{"username": "ctx@acme.com", "enterprise_user_id": 4}],
    )
    mc = _FakeMcParams(roles=[_KEEPER_ADMIN_ROLE])
    mc.enterprise["role_users"] = [{"enterprise_user_id": 4, "role_id": 12345}]
    provider = _Provider(mc_params=mc)
    manifest = _manifest({"uid_ref": "ctx", "email": "ctx@acme.com"})
    plan = build_plan(
        manifest_name=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        changes=[_create_change("ctx", "ctx@acme.com")],
        order=["ctx"],
    )
    provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)

    args, kwargs = fakes["enterprise_user_command_instance"].execute.call_args
    # The first positional arg is the params object - must be the MC params,
    # not the MSP params.
    passed_params = args[0] if args else kwargs.get("params")
    assert passed_params is mc, (
        "role-attach must pass the MC-scoped params (same identity as the "
        "user CREATE), not the MSP-parent params or a fresh derive"
    )


# ---------------------------------------------------------------------------
# Test 5 - Role attach API failure leaves user CREATE intact, marks outcome
# ---------------------------------------------------------------------------


def test_role_attach_api_failure_user_persists_outcome_carries_marker(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """EnterpriseUserCommand.execute raising → user CREATE outcome is preserved,
    outcome carries role_attach_failed=True + next_action; the user is not
    rolled back (no good rollback path mid-bootstrap)."""
    _patch_commander(
        monkeypatch,
        record_uid="rec-fail-1",
        enterprise_after_sync=[{"username": "fail@acme.com", "enterprise_user_id": 5}],
        enterprise_user_command_side_effect=RuntimeError("role API exploded"),
    )
    mc = _FakeMcParams(roles=[_KEEPER_ADMIN_ROLE])
    provider = _Provider(mc_params=mc)
    manifest = _manifest({"uid_ref": "fail", "email": "fail@acme.com"})
    plan = build_plan(
        manifest_name=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        changes=[_create_change("fail", "fail@acme.com")],
        order=["fail"],
    )
    with caplog.at_level(logging.ERROR, logger=mixin_mod.LOGGER.name):
        outcomes = provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)

    details = outcomes[0].details
    # The CREATE succeeded - outcome.action stays "create", stashed_record_uid present.
    assert outcomes[0].action == "create"
    assert details.get("stashed_record_uid") == "rec-fail-1"
    # But the role attach is flagged.
    assert details.get("role_attach_failed") is True
    assert details.get("role_attached") == []
    # Operator-actionable next_action present.
    assert "enterprise-user --add-role" in (details.get("role_attach_next_action") or "")
    # No exception bubbles up - user CREATE is not rolled back.


# ---------------------------------------------------------------------------
# Test 6 - NOOP plan row never triggers role attach (idempotent re-apply)
# ---------------------------------------------------------------------------


def test_role_attach_skipped_for_noop_plan_rows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """NOOP plan row (existing user) → no EnterpriseUserCommand invocation."""
    fakes = _patch_commander(
        monkeypatch,
        record_uid="rec-noop-1",
        enterprise_after_sync=[{"username": "demo@acme.com", "enterprise_user_id": 7}],
    )
    mc = _FakeMcParams(roles=[_KEEPER_ADMIN_ROLE])
    provider = _Provider(mc_params=mc)
    manifest = _manifest({"uid_ref": "demo", "email": "demo@acme.com"})
    plan = build_plan(
        manifest_name=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        changes=[_noop_change("demo", "demo@acme.com", keeper_uid="7")],
        order=["demo"],
    )
    outcomes = provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)

    assert outcomes[0].action == "noop"
    fakes["enterprise_user_command_instance"].execute.assert_not_called()
    fakes["command_instance"].execute.assert_not_called()


# ---------------------------------------------------------------------------
# Test 7 - Role-attached field is always present on the outcome
# ---------------------------------------------------------------------------


def test_role_attached_key_always_present_in_outcome(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Defence-in-depth: regardless of admin flag value, ``role_attached`` key
    must be present on every CREATE outcome's details so downstream readers
    don't have to special-case the absence path."""
    _patch_commander(
        monkeypatch,
        record_uid="rec-key-1",
        enterprise_after_sync=[{"username": "key@acme.com", "enterprise_user_id": 9}],
    )
    mc = _FakeMcParams(roles=[_KEEPER_ADMIN_ROLE])
    provider = _Provider(mc_params=mc)
    manifest = _manifest({"uid_ref": "key1", "email": "key@acme.com", "admin": False})
    plan = build_plan(
        manifest_name=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        changes=[_create_change("key1", "key@acme.com")],
        order=["key1"],
    )
    outcomes = provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)
    assert "role_attached" in outcomes[0].details
    assert isinstance(outcomes[0].details["role_attached"], list)
