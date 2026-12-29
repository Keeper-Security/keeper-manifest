"""Phase A.3 - server-side TOTP enrolment wire on ``msp-target-admin-bootstrap.v1``.

Replaces the empty-probe path inside ``_try_enrol_totp_admin_on_behalf`` with
a real two-step ``authentication/2fa_add`` + ``authentication/2fa_add_validate``
flow built on top of Phase A.2's ``authenticate_as_bootstrapped_user``.

Contract pinned by these tests:

1. **Happy path** - auth-as-user succeeds, 2fa_add returns a base32 server
   seed, ``pyotp.TOTP(seed).now()`` computes a 6-digit code, 2fa_add_validate
   returns success, the stash record's ``oneTimeCode`` field is overwritten
   with a URI built from the server seed (NOT the locally-generated one),
   outcome carries ``totp_enrolled_server_side=True`` +
   ``totp_enrolment_required=False`` + ``totp_seed_source="server-generated"``.
2. **auth-as-user failure** - server-side enrol path aborts cleanly; falls
   back to the legacy seed-stash-only behaviour with
   ``totp_seed_source="operator-vault"``. NOTE: the row's existing
   locally-generated URI must remain intact (no partial mutation).
3. **2fa_add failure** - same fallback as #2; clean abort, no validate post.
4. **Validate code mismatch** - first validate code rejected; helper recomputes
   ``.now()`` and retries once; if the retry also fails, fall back to legacy
   seed-stash with ``totp_seed_source="operator-vault"``.
5. **Restash failure after successful server enrol** - server-side enrol
   succeeded (the user IS now 2FA-on); outcome carries
   ``totp_enrolled_server_side=True`` and ``restash_succeeded=False`` so the
   operator knows the local stash record is stale.
6. **Opt-out** (``enrol_totp: false``) - entire auth-as-user path is skipped;
   no auth call, no 2fa_add call.
7. **Idempotent re-apply** - NOOP plan row → no auth-as-user, no 2fa_add.
8. **Pyotp seed format validation** - server returns a non-base32 seed → helper
   refuses to compute a code (CapabilityError-style fallback into
   ``operator-vault``); never attempts ``pyotp.TOTP(<bad>)``.
"""

from __future__ import annotations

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
# Fakes (mirror the existing TOTP test surface)
# ---------------------------------------------------------------------------


class _FakeMcParams:
    def __init__(
        self,
        *,
        users: list[dict[str, Any]] | None = None,
        roles: list[dict[str, Any]] | None = None,
        record_cache: dict[str, dict[str, Any]] | None = None,
        record_owner_cache: dict[str, Any] | None = None,
    ) -> None:
        self.device_token: str | None = None
        self.device_private_key: str | None = None
        self.config: dict[str, str] = {}
        self.enterprise = {
            "users": list(users or []),
            "roles": list(
                roles or [{"role_id": 1, "data": {"displayname": "Keeper Administrator"}}]
            ),
        }
        self.record_cache: dict[str, dict[str, Any]] = dict(record_cache or {})
        self.record_owner_cache: dict[str, Any] = dict(record_owner_cache or {})


class _FakeMspParams:
    device_token = "msp-device-token-xxx"
    device_private_key = "MSP-PRIVATE-KEY-BYTES"

    def __init__(self) -> None:
        self.config = {"device_token": self.device_token, "private_key": self.device_private_key}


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
            "admin_bootstraps": [{"admin": False, **row} for row in rows],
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


# Server-generated seed used by the happy-path fakes. Must be valid base32.
_SERVER_SEED = "JBSWY3DPEHPK3PXP"
_LOCAL_SEED = "ABCD1234EFGH5678"


def _patch_commander_for_totp_server(
    monkeypatch: pytest.MonkeyPatch,
    *,
    record_uid: str = "rec-srv-1",
    enterprise_after_sync: list[dict[str, Any]] | None = None,
    fake_record: _FakeRecord | None = None,
    auth_as_user_side_effect: Any = None,
    twofa_add_side_effect: Any = None,
    twofa_validate_side_effect: Any = None,
    server_seed: str = _SERVER_SEED,
    pyotp_now_values: list[str] | None = None,
    restash_side_effect: Any = None,
    populate_owner_cache: bool = True,
) -> dict[str, Any]:
    """Install fakes for: CreateEnterpriseUserCommand, api, vault, record_management,
    pyotp, EnterpriseUserCommand (role attach), and the new auth_as_user +
    2fa_add / 2fa_add_validate hooks."""
    command_instance = MagicMock(name="CreateEnterpriseUserCommand")
    command_instance.execute = MagicMock(return_value=record_uid)
    command_cls = MagicMock(return_value=command_instance)
    monkeypatch.setattr(mixin_mod, "_import_create_enterprise_user_command", lambda: command_cls)

    api_mock = MagicMock(name="keepercommander.api")
    enterprise_rows = list(enterprise_after_sync or [])

    def _sync_down(params: Any) -> None:
        params.enterprise["users"] = list(enterprise_rows)
        if record_uid and not getattr(params, "record_cache", None):
            params.record_cache = {}
        if record_uid:
            params.record_cache[record_uid] = {"record_uid": record_uid}
            if populate_owner_cache:
                owner_cache = getattr(params, "record_owner_cache", None)
                if not isinstance(owner_cache, dict):
                    owner_cache = {}
                    params.record_owner_cache = owner_cache
                owner_cache.setdefault(record_uid, type("_Owner", (), {"owner": True})())

    api_mock.sync_down.side_effect = _sync_down
    api_mock.query_enterprise = MagicMock()

    # 2fa_add / 2fa_add_validate are dispatched via api.communicate_rest;
    # capture every call and route by endpoint string.
    rest_calls: list[dict[str, Any]] = []

    class _TwoFactorAddResponse:
        def __init__(self, *, challenge: str) -> None:
            self.challenge = challenge

    class _TwoFactorValidateResponse:
        def __init__(self) -> None:
            self.encryptedLoginToken = b""

    def _communicate_rest(params: Any, rq: Any, endpoint: str, **kwargs: Any) -> Any:
        rest_calls.append({"endpoint": endpoint, "rq": rq, "kwargs": kwargs})
        if endpoint == "authentication/2fa_add":
            if twofa_add_side_effect is not None:
                if isinstance(twofa_add_side_effect, BaseException):
                    raise twofa_add_side_effect
                return twofa_add_side_effect
            return _TwoFactorAddResponse(challenge=server_seed)
        if endpoint == "authentication/2fa_add_validate":
            if twofa_validate_side_effect is not None:
                if isinstance(twofa_validate_side_effect, BaseException):
                    raise twofa_validate_side_effect
                if callable(twofa_validate_side_effect):
                    return twofa_validate_side_effect(rq)
                return twofa_validate_side_effect
            return _TwoFactorValidateResponse()
        return MagicMock()

    api_mock.communicate_rest.side_effect = _communicate_rest
    monkeypatch.setattr(mixin_mod, "_import_commander_api", lambda: api_mock)

    vault_mock = MagicMock(name="keepercommander.vault")
    vault_mock.TypedField = _FakeTypedField
    # Default fake record carries a ``password`` typed field - mirrors what
    # CreateEnterpriseUserCommand writes into the stash record at provision
    # time (the temp master password for the freshly-created MC admin).
    if fake_record is None:
        fake_record = _FakeRecord(
            record_uid,
            fields=[_FakeTypedField("password", "TEMP-OTP-FROM-STASH-XXX")],
        )
    elif not any(getattr(f, "type", "") == "password" for f in fake_record.fields):
        fake_record.fields.append(_FakeTypedField("password", "TEMP-OTP-FROM-STASH-XXX"))
    record_holder = {"record": fake_record}
    vault_mock.KeeperRecord.load = MagicMock(
        side_effect=lambda params, uid: record_holder["record"]
    )
    monkeypatch.setattr(mixin_mod, "_import_commander_vault", lambda: vault_mock)

    rm_mock = MagicMock(name="keepercommander.record_management")
    if restash_side_effect is not None:
        rm_mock.update_record.side_effect = restash_side_effect
    monkeypatch.setattr(mixin_mod, "_import_commander_record_management", lambda: rm_mock)

    # Also route sealed gateway facade imports to the same fakes.
    from keeper_manifest.providers import _commander_facade

    monkeypatch.setattr(_commander_facade, "keeper_vault_module", lambda: vault_mock)
    monkeypatch.setattr(_commander_facade, "keeper_record_management_module", lambda: rm_mock)

    pyotp_mock = MagicMock(name="pyotp")
    pyotp_mock.random_base32 = MagicMock(return_value=_LOCAL_SEED)

    class _FakeTotp:
        def __init__(self, secret: str) -> None:
            self.secret = secret
            self._calls = 0
            self._values = list(pyotp_now_values or ["123456", "654321"])

        def now(self) -> str:
            v = self._values[min(self._calls, len(self._values) - 1)]
            self._calls += 1
            return v

    pyotp_mock.TOTP = _FakeTotp
    monkeypatch.setattr(mixin_mod, "_import_pyotp", lambda: pyotp_mock)

    eu_command_instance = MagicMock(name="EnterpriseUserCommand")
    eu_command_instance.execute = MagicMock(return_value=None)
    monkeypatch.setattr(
        mixin_mod,
        "_import_enterprise_user_command",
        lambda: MagicMock(return_value=eu_command_instance),
    )

    # Auth-as-user hook - Phase A.3 binds to it. Module attribute we install
    # for the bootstrap module to find (production import path is
    # keeper_manifest.providers._commander_mixins.auth_as_user).
    auth_as_user_mock = MagicMock(name="authenticate_as_bootstrapped_user")
    if auth_as_user_side_effect is not None:
        if isinstance(auth_as_user_side_effect, BaseException):
            auth_as_user_mock.side_effect = auth_as_user_side_effect
        else:
            auth_as_user_mock.side_effect = auth_as_user_side_effect
    else:
        auth_as_user_mock.return_value = (
            MagicMock(name="authenticated_user_params", session_token="user-sess-tok"),
            "NEW-PERMANENT-PASSWORD-32CHARS",
        )
    monkeypatch.setattr(
        mixin_mod,
        "_import_authenticate_as_bootstrapped_user",
        lambda: auth_as_user_mock,
        raising=False,
    )

    return {
        "command_instance": command_instance,
        "api": api_mock,
        "vault": vault_mock,
        "record_management": rm_mock,
        "pyotp": pyotp_mock,
        "record_holder": record_holder,
        "rest_calls": rest_calls,
        "auth_as_user": auth_as_user_mock,
    }


# ---------------------------------------------------------------------------
# Test 1 - Happy path
# ---------------------------------------------------------------------------


def test_server_side_totp_happy_path_replaces_local_seed_uri(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """auth-as-user OK → 2fa_add returns server seed → validate OK → stash
    record's oneTimeCode is overwritten with URI built from SERVER seed."""
    fake_record = _FakeRecord("rec-srv-1")
    fakes = _patch_commander_for_totp_server(
        monkeypatch,
        record_uid="rec-srv-1",
        enterprise_after_sync=[{"username": "demo@acme.com", "enterprise_user_id": 1}],
        fake_record=fake_record,
    )
    provider = _Provider()
    manifest = _manifest({"uid_ref": "demo", "email": "demo@acme.com"})
    plan = build_plan(
        manifest_name=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        changes=[_create_change("demo", "demo@acme.com")],
        order=["demo"],
    )
    outcomes = provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)

    details = outcomes[0].details
    assert details["totp_enrolled_server_side"] is True
    assert details["totp_enrolment_required"] is False
    assert details["totp_seed_source"] == "server-generated"
    fakes["auth_as_user"].assert_called_once()
    # 2fa_add then 2fa_add_validate were both posted:
    endpoints = [c["endpoint"] for c in fakes["rest_calls"]]
    assert "authentication/2fa_add" in endpoints
    assert "authentication/2fa_add_validate" in endpoints
    # Stash record's oneTimeCode carries the SERVER seed (not the local one):
    otp_fields = [f for f in fake_record.fields if f.type == "oneTimeCode"]
    assert len(otp_fields) == 1
    assert _SERVER_SEED in otp_fields[0].value[0]
    assert _LOCAL_SEED not in otp_fields[0].value[0]


# ---------------------------------------------------------------------------
# Test 2 - auth-as-user failure → fallback
# ---------------------------------------------------------------------------


def test_auth_as_user_failure_fails_closed_for_non_admin_even_when_stash_succeeds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Negative holdout: admin: false, enrol_totp: true where auth-as-user
    fails while stash write succeeds MUST fail closed and never return
    action='create' success."""
    from keeper_manifest.core.errors import CapabilityError

    fake_record = _FakeRecord("rec-srv-2")
    fakes = _patch_commander_for_totp_server(
        monkeypatch,
        record_uid="rec-srv-2",
        enterprise_after_sync=[{"username": "demo@acme.com", "enterprise_user_id": 2}],
        fake_record=fake_record,
        auth_as_user_side_effect=CapabilityError(
            reason="device approval did not stick",
            resource_type="msp-target-admin-bootstrap.v1",
        ),
    )
    provider = _Provider()
    manifest = _manifest({"uid_ref": "demo", "email": "demo@acme.com", "admin": False})
    plan = build_plan(
        manifest_name=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        changes=[_create_change("demo", "demo@acme.com")],
        order=["demo"],
    )
    with pytest.raises(CapabilityError) as exc_info:
        provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)

    err = exc_info.value
    assert err.context["provisioning_state"] == "incomplete_totp_enrolment"
    assert err.context["login_ready"] is False
    assert err.context["admin"] is False
    mfa_status = err.context["mfa_status"]
    assert mfa_status["requested"] is True
    assert mfa_status["enrolled_server_side"] is False
    assert mfa_status["enrolment_required"] is True
    assert mfa_status["stash_write_succeeded"] is True
    assert mfa_status["seed_source"] == "operator-vault"
    assert "do not treat" in (err.next_action or "").lower()
    assert "enterprise-user --delete" in (err.next_action or "")
    # No 2fa_add post:
    endpoints = [c["endpoint"] for c in fakes["rest_calls"]]
    assert "authentication/2fa_add" not in endpoints
    # Stash field alone is never treated as proof of Keeper-side enrollment:
    otp_fields = [f for f in fake_record.fields if f.type == "oneTimeCode"]
    assert len(otp_fields) == 1
    assert _LOCAL_SEED in otp_fields[0].value[0]


def test_auth_as_user_failure_fails_closed_for_admin_too(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """admin: true, enrol_totp: true also fails closed and skips admin role attach."""
    from keeper_manifest.core.errors import CapabilityError

    fake_record = _FakeRecord("rec-srv-2b")
    _patch_commander_for_totp_server(
        monkeypatch,
        record_uid="rec-srv-2b",
        enterprise_after_sync=[{"username": "admin@acme.com", "enterprise_user_id": 22}],
        fake_record=fake_record,
        auth_as_user_side_effect=CapabilityError(
            reason="device approval did not stick",
            resource_type="msp-target-admin-bootstrap.v1",
        ),
    )
    provider = _Provider()
    manifest = _manifest({"uid_ref": "adm", "email": "admin@acme.com", "admin": True})
    plan = build_plan(
        manifest_name=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        changes=[_create_change("adm", "admin@acme.com")],
        order=["adm"],
    )
    with pytest.raises(CapabilityError) as exc_info:
        provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)

    err = exc_info.value
    assert err.context["admin"] is True
    assert err.context["login_ready"] is False
    assert "admin role attachment was intentionally skipped" in err.reason


# ---------------------------------------------------------------------------
# Test 3 - 2fa_add failure → fail closed
# ---------------------------------------------------------------------------


def test_twofa_add_failure_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """2fa_add raises server-side → no validate post; apply fails closed."""
    from keeper_manifest.core.errors import CapabilityError

    fake_record = _FakeRecord("rec-srv-3")
    fakes = _patch_commander_for_totp_server(
        monkeypatch,
        record_uid="rec-srv-3",
        enterprise_after_sync=[{"username": "demo@acme.com", "enterprise_user_id": 3}],
        fake_record=fake_record,
        twofa_add_side_effect=RuntimeError("backend rejected 2fa_add"),
    )
    provider = _Provider()
    manifest = _manifest({"uid_ref": "demo", "email": "demo@acme.com"})
    plan = build_plan(
        manifest_name=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        changes=[_create_change("demo", "demo@acme.com")],
        order=["demo"],
    )
    with pytest.raises(CapabilityError) as exc_info:
        provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)

    mfa_status = exc_info.value.context["mfa_status"]
    assert mfa_status["enrolled_server_side"] is False
    assert mfa_status["seed_source"] == "operator-vault"
    endpoints = [c["endpoint"] for c in fakes["rest_calls"]]
    assert "authentication/2fa_add" in endpoints
    assert "authentication/2fa_add_validate" not in endpoints
    otp_fields = [f for f in fake_record.fields if f.type == "oneTimeCode"]
    assert _LOCAL_SEED in otp_fields[0].value[0]


# ---------------------------------------------------------------------------
# Test 4 - Validate code mismatch retries once then fails closed
# ---------------------------------------------------------------------------


def test_validate_code_mismatch_retries_once_then_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """First 2fa_add_validate post fails; retry with fresh .now() also fails;
    apply fails closed."""
    from keeper_manifest.core.errors import CapabilityError

    validate_calls = {"n": 0}

    def _validate(rq: Any) -> Any:
        validate_calls["n"] += 1
        raise RuntimeError("totp code rejected")

    fake_record = _FakeRecord("rec-srv-4")
    _patch_commander_for_totp_server(
        monkeypatch,
        record_uid="rec-srv-4",
        enterprise_after_sync=[{"username": "demo@acme.com", "enterprise_user_id": 4}],
        fake_record=fake_record,
        twofa_validate_side_effect=_validate,
    )
    provider = _Provider()
    manifest = _manifest({"uid_ref": "demo", "email": "demo@acme.com"})
    plan = build_plan(
        manifest_name=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        changes=[_create_change("demo", "demo@acme.com")],
        order=["demo"],
    )
    with pytest.raises(CapabilityError) as exc_info:
        provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)

    assert validate_calls["n"] == 2  # one initial + one retry
    mfa_status = exc_info.value.context["mfa_status"]
    assert mfa_status["enrolled_server_side"] is False
    assert mfa_status["seed_source"] == "operator-vault"


# ---------------------------------------------------------------------------
# Test 5 - Server enrol succeeded but restash failed → fail closed
# ---------------------------------------------------------------------------


def test_server_enrol_success_with_restash_failure_fails_closed_keeping_server_flag(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Server enrol succeeds (the user IS now 2FA-on); restash on the stash
    record raises; apply fails closed while context preserves
    totp_enrolled_server_side=True AND restash_succeeded=False."""
    from keeper_manifest.core.errors import CapabilityError

    fake_record = _FakeRecord("rec-srv-5")
    _patch_commander_for_totp_server(
        monkeypatch,
        record_uid="rec-srv-5",
        enterprise_after_sync=[{"username": "demo@acme.com", "enterprise_user_id": 5}],
        fake_record=fake_record,
        restash_side_effect=RuntimeError("record write failed"),
    )
    provider = _Provider()
    manifest = _manifest({"uid_ref": "demo", "email": "demo@acme.com", "admin": False})
    plan = build_plan(
        manifest_name=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        changes=[_create_change("demo", "demo@acme.com")],
        order=["demo"],
    )
    with pytest.raises(CapabilityError) as exc_info:
        provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)

    err = exc_info.value
    assert err.context["provisioning_state"] == "incomplete_totp_enrolment"
    assert err.context["login_ready"] is False
    mfa_status = err.context["mfa_status"]
    assert mfa_status["enrolled_server_side"] is True  # server side IS authoritative
    assert mfa_status["seed_source"] == "server-generated"
    assert mfa_status["restash_succeeded"] is False  # stash record is stale
    assert "stash record write failed" in err.reason


# ---------------------------------------------------------------------------
# Test 6 - Opt-out per-row
# ---------------------------------------------------------------------------


def test_enrol_totp_false_skips_entire_auth_as_user_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """enrol_totp: false → no auth-as-user, no 2fa_add. Outcome carries
    totp_requested=False; totp_seed_source absent or 'operator-vault' OK
    (no enrolment attempted, so the 'source' field is moot)."""
    fakes = _patch_commander_for_totp_server(
        monkeypatch,
        record_uid="rec-srv-6",
        enterprise_after_sync=[{"username": "olive@acme.com", "enterprise_user_id": 6}],
    )
    provider = _Provider()
    manifest = _manifest({"uid_ref": "olive", "email": "olive@acme.com", "enrol_totp": False})
    plan = build_plan(
        manifest_name=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        changes=[_create_change("olive", "olive@acme.com")],
        order=["olive"],
    )
    outcomes = provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)

    details = outcomes[0].details
    assert details["totp_requested"] is False
    fakes["auth_as_user"].assert_not_called()
    endpoints = [c["endpoint"] for c in fakes["rest_calls"]]
    assert "authentication/2fa_add" not in endpoints


# ---------------------------------------------------------------------------
# Test 7 - Idempotent re-apply (NOOP plan row)
# ---------------------------------------------------------------------------


def test_noop_plan_row_never_attempts_server_totp_enrolment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """NOOP plan row → no auth-as-user, no 2fa_add."""
    fakes = _patch_commander_for_totp_server(
        monkeypatch,
        record_uid="rec-srv-7",
        enterprise_after_sync=[{"username": "demo@acme.com", "enterprise_user_id": 7}],
    )
    provider = _Provider()
    manifest = _manifest({"uid_ref": "demo", "email": "demo@acme.com"})
    plan = build_plan(
        manifest_name=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        changes=[_noop_change("demo", "demo@acme.com", keeper_uid="7")],
        order=["demo"],
    )
    outcomes = provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)
    assert outcomes[0].action == "noop"
    fakes["auth_as_user"].assert_not_called()
    assert fakes["rest_calls"] == []


# ---------------------------------------------------------------------------
# Test 8 - Pyotp seed format validation
# ---------------------------------------------------------------------------


def test_server_seed_format_validation_rejects_non_base32(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Server returns a non-base32 seed → helper refuses to compute a code,
    and apply fails closed. Crucially, ``pyotp.TOTP`` is not instantiated with
    a malformed seed (defence-in-depth - pyotp's behaviour on a malformed seed
    is implementation-defined)."""
    from keeper_manifest.core.errors import CapabilityError

    fake_record = _FakeRecord("rec-srv-8")
    fakes = _patch_commander_for_totp_server(
        monkeypatch,
        record_uid="rec-srv-8",
        enterprise_after_sync=[{"username": "demo@acme.com", "enterprise_user_id": 8}],
        fake_record=fake_record,
        server_seed="!!!NOT-BASE32!!!",  # contains chars outside [A-Z2-7]
    )
    # Patch pyotp.TOTP to raise loudly so we can assert it was never called.
    pyotp_totp_calls: list[str] = []
    real_totp = fakes["pyotp"].TOTP

    class _RecordingTOTP(real_totp):  # type: ignore[misc, valid-type]
        def __init__(self, secret: str) -> None:
            pyotp_totp_calls.append(secret)
            super().__init__(secret)

    fakes["pyotp"].TOTP = _RecordingTOTP

    provider = _Provider()
    manifest = _manifest({"uid_ref": "demo", "email": "demo@acme.com"})
    plan = build_plan(
        manifest_name=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        changes=[_create_change("demo", "demo@acme.com")],
        order=["demo"],
    )
    with pytest.raises(CapabilityError) as exc_info:
        provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)

    mfa_status = exc_info.value.context["mfa_status"]
    assert mfa_status["enrolled_server_side"] is False
    assert mfa_status["seed_source"] == "operator-vault"
    # pyotp.TOTP was never called with the malformed seed:
    assert "!!!NOT-BASE32!!!" not in pyotp_totp_calls
    # 2fa_add WAS posted (we got the bad seed back from it), but
    # 2fa_add_validate was NOT posted (we refused on seed validation):
    endpoints = [c["endpoint"] for c in fakes["rest_calls"]]
    assert "authentication/2fa_add" in endpoints
    assert "authentication/2fa_add_validate" not in endpoints


@pytest.mark.parametrize("owner_mode", ["missing", "false"])
def test_unowned_stash_record_fails_closed_with_zero_mutations(
    monkeypatch: pytest.MonkeyPatch,
    owner_mode: str,
) -> None:
    """Missing or False record_owner_cache entry must refuse restash with PermissionError."""
    fakes = _patch_commander_for_totp_server(
        monkeypatch,
        record_uid="rec-srv-unowned",
        enterprise_after_sync=[{"username": "demo@acme.com", "enterprise_user_id": 9}],
        populate_owner_cache=False,
    )
    owner_cache = (
        {}
        if owner_mode == "missing"
        else {"rec-srv-unowned": type("_Owner", (), {"owner": False})()}
    )
    provider = _Provider(mc_params=_FakeMcParams(record_owner_cache=owner_cache))
    manifest = _manifest({"uid_ref": "demo", "email": "demo@acme.com"})
    plan = build_plan(
        manifest_name=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        changes=[_create_change("demo", "demo@acme.com")],
        order=["demo"],
    )
    with pytest.raises(PermissionError, match="owner_proof"):
        provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)
    fakes["record_management"].update_record.assert_not_called()
